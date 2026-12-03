//! Static recursive-descent function recovery and control-flow-graph
//! construction for x86 and x86-64 code using iced-x86. Nothing is executed or
//! emulated: instructions are only decoded.
//!
//! Function starts are seeded from the entry point, exports and the x64
//! exception directory (.pdata), then extended with direct call targets, tail
//! jump targets and address-taken code pointers. Every stage is bounded by
//! AnalysisConfig limits; anything that cannot be resolved statically is
//! recorded as an unresolved region rather than guessed.

use crate::config::AnalysisConfig;
use crate::evidence::*;
use crate::pe::PeHeaders;
use crate::util::sha256_hex;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

pub struct ImportSlot {
    pub id: String,
    /// Function name or "#ordinal" (dll-independent label used in fingerprints).
    pub label: String,
}

pub struct StringRef {
    pub id: String,
    pub value: String,
}

pub struct DisasmInput<'a> {
    pub bytes: &'a [u8],
    pub hdr: &'a PeHeaders,
    pub bitness: u32,
    /// IAT slot RVA -> import.
    pub iat: HashMap<u32, ImportSlot>,
    /// String start RVA -> string.
    pub strings: HashMap<u32, StringRef>,
    pub seeds: Vec<(u32, &'static str)>,
    /// pdata begin -> end, for root entries only.
    pub pdata: BTreeMap<u32, u32>,
    /// root begin -> further (begin, end) pieces of the same function (chained unwind info).
    pub chunks: BTreeMap<u32, Vec<(u32, u32)>>,
    /// Import ids that never return (e.g. KeBugCheckEx).
    pub noreturn_imports: BTreeSet<String>,
}

/// Per-function data handed to Layer B (not retained as evidence).
pub struct FunctionAux {
    /// Normalised instruction tokens in canonical block order.
    pub tokens: Vec<String>,
    /// CFG edges between canonical block numbers.
    pub cfg_edges: Vec<(u32, u32)>,
    pub block_count: u32,
    pub back_edges: u32,
    pub returns: u32,
}

pub struct DisasmOutput {
    pub functions: Vec<FunctionEvidence>,
    pub aux: Vec<FunctionAux>,
    pub coverage: CoverageEvidence,
    pub unresolved: Vec<UnresolvedRegion>,
    pub warnings: Vec<String>,
}

struct ExecRange {
    start: u32,
    end: u32,
    raw_ptr: usize,
    covered: Vec<bool>,
}

#[derive(Clone, Debug, PartialEq)]
enum Tracked {
    Func(u32),
    Import(String),
    /// Two 64-bit lanes of a vector register holding code pointers.
    Lanes([Option<u32>; 2]),
    /// Address "some register + displacement" (e.g. lea rdi, [rbx+0x70]).
    Offset(i64),
    /// A small constant (e.g. a repeat count in ecx).
    Const(u64),
}

struct Recovered {
    insns: BTreeMap<u32, Instruction>,
    leaders: BTreeSet<u32>,
    tail_sites: BTreeSet<u32>,
    run_end: BTreeMap<u32, &'static str>,
    truncated: bool,
}

struct Ctx<'a> {
    inp: &'a DisasmInput<'a>,
    cfg: &'a AnalysisConfig,
    exec: Vec<ExecRange>,
    total_insns: usize,
    unresolved: BTreeMap<String, UnresolvedRegion>,
    unresolved_dropped: usize,
    coverage: CoverageEvidence,
    factory: InstructionInfoFactory,
}

fn is_imm(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

fn is_near_branch(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
}

/// Sign-extended negative 32-bit immediates are folded to their 32-bit form so
/// that "mov eax, 0xC0000001" and "mov rax, -0x3fffffff" normalise equally.
fn norm_imm(v: u64) -> u64 {
    let s = v as i64;
    if s < 0 && s >= i32::MIN as i64 {
        (v as u32) as u64
    } else {
        v
    }
}

fn is_terminator_flow(f: FlowControl) -> bool {
    matches!(
        f,
        FlowControl::ConditionalBranch
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Return
            | FlowControl::Interrupt
            | FlowControl::Exception
    )
}

pub fn sensitive_category(ins: &Instruction) -> Option<&'static str> {
    use Mnemonic::*;
    match ins.mnemonic() {
        Rdmsr | Wrmsr => Some("msr_access"),
        In | Out | Insb | Insw | Insd | Outsb | Outsw | Outsd => Some("port_io"),
        Cli | Sti => Some("interrupt_flag_control"),
        Lgdt | Lidt | Lldt | Ltr | Sgdt | Sidt | Sldt | Str => Some("descriptor_table_access"),
        Invlpg | Wbinvd | Invd | Invpcid => Some("cache_tlb_control"),
        Swapgs | Sysret | Sysexit => Some("privileged_transition"),
        Syscall | Sysenter => Some("syscall_instruction"),
        Vmcall | Vmlaunch | Vmresume | Vmxon | Vmxoff | Vmptrld | Vmptrst | Vmread | Vmwrite
        | Vmclear | Invept | Invvpid | Vmfunc => Some("virtualization_instructions"),
        Hlt => Some("halt"),
        Xsetbv => Some("xcr_write"),
        Rdpmc => Some("performance_counter_access"),
        Mov => {
            for i in 0..ins.op_count() {
                if ins.op_kind(i) == OpKind::Register {
                    let r = ins.op_register(i);
                    if r.is_cr() {
                        return Some("control_register_access");
                    }
                    if r.is_dr() {
                        return Some("debug_register_access");
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn reg_token(r: Register) -> String {
    if r == Register::None {
        return String::new();
    }
    let full = r.full_register();
    if full == Register::RSP || full == Register::ESP {
        return format!("sp{}", r.size());
    }
    if r.is_gpr() {
        return format!("g{}", r.size());
    }
    if r.is_xmm() || r.is_ymm() || r.is_zmm() {
        return format!("v{}", r.size());
    }
    format!("{r:?}").to_ascii_lowercase()
}

impl<'a> Ctx<'a> {
    fn new(inp: &'a DisasmInput<'a>, cfg: &'a AnalysisConfig) -> Self {
        let mut exec = Vec::new();
        let mut coverage = CoverageEvidence::default();
        for s in inp.hdr.sections.iter().filter(|s| s.is_executable()) {
            let len = s.mapped_len();
            if len == 0 {
                continue;
            }
            coverage.executable_bytes += len as u64;
            exec.push(ExecRange {
                start: s.virtual_address,
                end: s.virtual_address + len,
                raw_ptr: s.raw_ptr as usize,
                covered: vec![false; len as usize],
            });
        }
        Ctx {
            inp,
            cfg,
            exec,
            total_insns: 0,
            unresolved: BTreeMap::new(),
            unresolved_dropped: 0,
            coverage,
            factory: InstructionInfoFactory::new(),
        }
    }

    fn range_of(&self, rva: u32) -> Option<usize> {
        self.exec.iter().position(|r| rva >= r.start && rva < r.end)
    }

    fn is_exec(&self, rva: u32) -> bool {
        self.range_of(rva).is_some()
    }

    fn va_to_rva(&self, va: u64) -> Option<u32> {
        let rva = va.checked_sub(self.inp.hdr.image_base)?;
        if rva < self.inp.hdr.size_of_image as u64 {
            Some(rva as u32)
        } else {
            None
        }
    }

    fn decode(&self, rva: u32) -> Option<Instruction> {
        let r = &self.exec[self.range_of(rva)?];
        let off = r.raw_ptr + (rva - r.start) as usize;
        let end = r.raw_ptr + (r.end - r.start) as usize;
        let slice = self.inp.bytes.get(off..end)?;
        let ip = self.inp.hdr.image_base.checked_add(rva as u64)?;
        let mut dec = Decoder::with_ip(self.inp.bitness, slice, ip, DecoderOptions::NONE);
        if !dec.can_decode() {
            return None;
        }
        let mut ins = Instruction::default();
        dec.decode_out(&mut ins);
        Some(ins)
    }

    fn mark_covered(&mut self, rva: u32, len: u32) {
        if let Some(i) = self.range_of(rva) {
            let r = &mut self.exec[i];
            let a = (rva - r.start) as usize;
            let b = (a + len as usize).min(r.covered.len());
            for c in &mut r.covered[a..b] {
                *c = true;
            }
        }
    }

    fn unresolved(&mut self, rva: u32, size: u32, kind: &str, detail: String) {
        let id = unr_id(rva, kind);
        if self.unresolved.contains_key(&id) {
            return;
        }
        if self.unresolved.len() >= self.cfg.max_unresolved_records {
            self.unresolved_dropped += 1;
            return;
        }
        self.unresolved.insert(
            id.clone(),
            UnresolvedRegion {
                id,
                rva,
                size,
                kind: kind.to_string(),
                detail,
            },
        );
    }

    fn branch_target(&self, ins: &Instruction) -> Option<u32> {
        if ins.op_count() > 0 && is_near_branch(ins.op_kind(0)) {
            self.va_to_rva(ins.near_branch_target())
        } else {
            None
        }
    }

    fn has_mem_operand(ins: &Instruction) -> bool {
        (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory)
    }

    /// Absolute target of a RIP-relative or absolute memory operand.
    fn mem_target(&self, ins: &Instruction) -> Option<u32> {
        if !Self::has_mem_operand(ins) {
            return None;
        }
        if matches!(ins.memory_segment(), Register::FS | Register::GS) {
            return None;
        }
        if ins.is_ip_rel_memory_operand() {
            return self.va_to_rva(ins.ip_rel_memory_address());
        }
        if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
            return self.va_to_rva(ins.memory_displacement64());
        }
        None
    }

    fn signed_disp(&self, ins: &Instruction) -> i64 {
        let d = ins.memory_displacement64();
        if self.inp.bitness == 64 {
            d as i64
        } else {
            (d as u32) as i32 as i64
        }
    }

    /// Reads a pointer-sized value stored in the file at rva and returns it as a
    /// code RVA when it points into executable data (e.g. a constant holding a
    /// function address that the compiler loads into a vector register).
    fn read_code_ptr(&self, rva: u32) -> Option<u32> {
        let off = self.inp.hdr.rva_to_offset(rva)?;
        let width = if self.inp.bitness == 64 { 8 } else { 4 };
        let b = self.inp.bytes.get(off..off.checked_add(width)?)?;
        let v = if width == 8 {
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64
        };
        self.va_to_rva(v).filter(|t| self.is_exec(*t))
    }

    /// The tracked value an instruction assigns to its destination register.
    fn assigned_value(
        &self,
        ins: &Instruction,
        regs: &HashMap<Register, Tracked>,
    ) -> Option<(Register, Tracked)> {
        if ins.op_count() != 2 || ins.op_kind(0) != OpKind::Register {
            return None;
        }
        let dst = ins.op_register(0).full_register();
        let mem_t = self.mem_target(ins);
        let src_reg =
            (ins.op_kind(1) == OpKind::Register).then(|| ins.op_register(1).full_register());
        match ins.mnemonic() {
            Mnemonic::Lea => match mem_t {
                Some(t) => self.is_exec(t).then_some((dst, Tracked::Func(t))),
                None if ins.memory_base() != Register::None
                    && ins.memory_index() == Register::None
                    && !matches!(ins.memory_base(), Register::RIP | Register::EIP) =>
                {
                    Some((dst, Tracked::Offset(self.signed_disp(ins))))
                }
                None => None,
            },
            Mnemonic::Mov => match ins.op_kind(1) {
                OpKind::Memory => {
                    if let Some(slot) = self.iat_import(mem_t) {
                        Some((dst, Tracked::Import(slot.id.clone())))
                    } else {
                        mem_t
                            .and_then(|t| self.read_code_ptr(t))
                            .map(|f| (dst, Tracked::Func(f)))
                    }
                }
                OpKind::Register => src_reg.and_then(|r| regs.get(&r)).map(|v| (dst, v.clone())),
                k if is_imm(k) => {
                    let v = ins.immediate(1);
                    match self.va_to_rva(v).filter(|t| v > 0xffff && self.is_exec(*t)) {
                        Some(t) => Some((dst, Tracked::Func(t))),
                        None => Some((dst, Tracked::Const(norm_imm(v)))),
                    }
                }
                _ => None,
            },
            Mnemonic::Movq | Mnemonic::Movd if ins.op_register(0).is_xmm() => {
                let f = match ins.op_kind(1) {
                    OpKind::Register => match src_reg.and_then(|r| regs.get(&r)) {
                        Some(Tracked::Func(f)) => Some(*f),
                        _ => None,
                    },
                    OpKind::Memory => mem_t.and_then(|t| self.read_code_ptr(t)),
                    _ => None,
                };
                f.map(|f| (dst, Tracked::Lanes([Some(f), None])))
            }
            Mnemonic::Punpcklqdq | Mnemonic::Movlhps => {
                let lane0 = |v: Option<&Tracked>| match v {
                    Some(Tracked::Lanes(l)) => l[0],
                    _ => None,
                };
                let a = lane0(regs.get(&dst));
                let b = lane0(src_reg.and_then(|r| regs.get(&r)));
                (a.is_some() || b.is_some()).then_some((dst, Tracked::Lanes([a, b])))
            }
            _ => None,
        }
    }

    fn iat_import(&self, rva: Option<u32>) -> Option<&'a ImportSlot> {
        rva.and_then(|r| self.inp.iat.get(&r))
    }

    /// If code at rva is "jmp [IAT slot]", the import it forwards to.
    fn thunk_import(&self, rva: u32) -> Option<&'a ImportSlot> {
        let ins = self.decode(rva)?;
        if ins.flow_control() == FlowControl::IndirectBranch {
            self.iat_import(self.mem_target(&ins))
        } else {
            None
        }
    }

    fn is_noreturn_call(&self, ins: &Instruction) -> bool {
        let slot = match ins.flow_control() {
            FlowControl::IndirectCall => self.iat_import(self.mem_target(ins)),
            FlowControl::Call => self.branch_target(ins).and_then(|t| self.thunk_import(t)),
            _ => None,
        };
        slot.is_some_and(|s| self.inp.noreturn_imports.contains(&s.id))
    }

    fn in_function(
        &self,
        t: u32,
        start: u32,
        ranges: Option<&[(u32, u32)]>,
        known: &BTreeSet<u32>,
    ) -> bool {
        if t == start {
            return true;
        }
        if known.contains(&t) || !self.is_exec(t) {
            return false;
        }
        if let Some(r) = ranges {
            return r.iter().any(|&(s, e)| t >= s && t < e);
        }
        let next_known = known.range(start + 1..).next().copied().unwrap_or(u32::MAX);
        t > start && t < next_known && t - start < 0x10_0000
    }

    fn recover(&mut self, start: u32, known: &BTreeSet<u32>) -> Recovered {
        // Address ranges known to belong to this function (all chained pieces).
        let ranges: Option<Vec<(u32, u32)>> = self.inp.pdata.get(&start).map(|&end| {
            let mut v = vec![(start, end)];
            v.extend(self.inp.chunks.get(&start).into_iter().flatten().copied());
            v
        });
        let mut rec = Recovered {
            insns: BTreeMap::new(),
            leaders: BTreeSet::from([start]),
            tail_sites: BTreeSet::new(),
            run_end: BTreeMap::new(),
            truncated: false,
        };
        let mut work = vec![start];
        'outer: while let Some(addr) = work.pop() {
            if rec.insns.contains_key(&addr) {
                continue;
            }
            if let Some((&prev, pins)) = rec.insns.range(..addr).next_back()
                && prev + pins.len() as u32 > addr
            {
                self.unresolved(
                    addr,
                    1,
                    "overlapping_instruction",
                    format!("branch target inside instruction at {prev:#x}"),
                );
                continue;
            }
            let mut cur = addr;
            loop {
                if rec.insns.len() >= self.cfg.max_instructions_per_function
                    || self.total_insns >= self.cfg.max_total_instructions
                {
                    rec.truncated = true;
                    self.unresolved(
                        cur,
                        0,
                        "analysis_limit",
                        "instruction budget exhausted".into(),
                    );
                    break 'outer;
                }
                if rec.insns.contains_key(&cur) {
                    rec.leaders.insert(cur);
                    break;
                }
                let Some(ins) = self.decode(cur) else {
                    self.unresolved(
                        cur,
                        0,
                        "end_of_code",
                        "control flow leaves executable data".into(),
                    );
                    break;
                };
                self.total_insns += 1;
                let len = ins.len() as u32;
                rec.insns.insert(cur, ins);
                if ins.is_invalid() {
                    self.coverage.invalid_instructions += 1;
                    self.unresolved(
                        cur,
                        len.max(1),
                        "invalid_instruction",
                        "bytes do not decode".into(),
                    );
                    break;
                }
                let next = cur.saturating_add(len);
                match ins.flow_control() {
                    FlowControl::ConditionalBranch => {
                        if let Some(t) = self.branch_target(&ins) {
                            if self.in_function(t, start, ranges.as_deref(), known) {
                                rec.leaders.insert(t);
                                work.push(t);
                            } else {
                                rec.tail_sites.insert(cur);
                            }
                        }
                        rec.leaders.insert(next);
                        work.push(next);
                        break;
                    }
                    FlowControl::UnconditionalBranch => {
                        if let Some(t) = self.branch_target(&ins) {
                            if self.in_function(t, start, ranges.as_deref(), known) {
                                rec.leaders.insert(t);
                                work.push(t);
                            } else {
                                rec.tail_sites.insert(cur);
                            }
                        }
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Return
                    | FlowControl::Interrupt
                    | FlowControl::Exception => break,
                    FlowControl::Call | FlowControl::IndirectCall
                        if self.is_noreturn_call(&ins) =>
                    {
                        break;
                    }
                    _ => {}
                }
                if ranges
                    .as_ref()
                    .is_some_and(|r| !r.iter().any(|&(s, e)| next >= s && next < e))
                    || !self.is_exec(next)
                {
                    rec.run_end.insert(cur, "end_of_code");
                    break;
                }
                cur = next;
            }
        }
        if rec.truncated
            && let Some((&last, _)) = rec.insns.iter().next_back()
        {
            rec.run_end.insert(last, "limit");
        }
        rec
    }

    fn classify_ref(&self, target: u32) -> (&'static str, Option<String>) {
        if let Some(slot) = self.inp.iat.get(&target) {
            ("import_slot", Some(slot.id.clone()))
        } else if self.is_exec(target) {
            ("code", Some(fn_id(target)))
        } else if let Some(s) = self.inp.strings.get(&target) {
            ("string", Some(s.id.clone()))
        } else {
            ("data", None)
        }
    }

    fn ref_token(&self, target: u32) -> String {
        if let Some(slot) = self.inp.iat.get(&target) {
            format!("imp:{}", slot.label)
        } else if self.is_exec(target) {
            "code".into()
        } else if let Some(s) = self.inp.strings.get(&target) {
            format!("str:{}", crate::util::short_hash(&s.value, 8))
        } else {
            "data".into()
        }
    }

    fn token(&self, ins: &Instruction, tail: bool) -> String {
        let mut t = format!("{:?}", ins.mnemonic()).to_ascii_lowercase();
        let flow = ins.flow_control();
        for i in 0..ins.op_count() {
            t.push(' ');
            match ins.op_kind(i) {
                OpKind::Register => t.push_str(&reg_token(ins.op_register(i))),
                k if is_near_branch(k) => {
                    let target = self.branch_target(ins);
                    let is_call = flow == FlowControl::Call;
                    match target {
                        Some(tg) if is_call || tail => match self.thunk_import(tg) {
                            Some(slot) => t.push_str(&format!("imp:{}", slot.label)),
                            None if self.is_exec(tg) => t.push_str("fn"),
                            None => t.push_str("ext"),
                        },
                        Some(_) => t.push_str("loc"),
                        None => t.push_str("ext"),
                    }
                }
                OpKind::Memory => {
                    let seg = match ins.memory_segment() {
                        Register::FS => "fs:",
                        Register::GS => "gs:",
                        _ => "",
                    };
                    let size = ins.memory_size().size();
                    if let Some(target) = self.mem_target(ins) {
                        t.push_str(&format!("m{size}[{}]", self.ref_token(target)));
                    } else {
                        let mut m = format!("{seg}m{size}[{}", reg_token(ins.memory_base()));
                        if ins.memory_index() != Register::None {
                            m.push_str(&format!(
                                "+{}*{}",
                                reg_token(ins.memory_index()),
                                ins.memory_index_scale()
                            ));
                        }
                        let d = self.signed_disp(ins);
                        if d != 0 {
                            if d.unsigned_abs() <= 0x1000 {
                                m.push_str(&format!("{d:+#x}"))
                            } else {
                                m.push_str("+D")
                            }
                        }
                        m.push(']');
                        t.push_str(&m);
                    }
                }
                k if is_imm(k) => {
                    let v = ins.immediate(i);
                    match self.va_to_rva(v).filter(|_| v > 0xffff) {
                        Some(target) => t.push_str(&format!("addr:{}", self.ref_token(target))),
                        None => t.push_str(&format!("{:#x}", norm_imm(v))),
                    }
                }
                _ => t.push_str("op"),
            }
        }
        t
    }

    /// Register-value transfer function for one instruction.
    fn transfer(&mut self, ins: &Instruction, regs: &mut HashMap<Register, Tracked>) {
        if ins.is_invalid() {
            return;
        }
        let set = self.assigned_value(ins, regs);
        let written: Vec<Register> = self
            .factory
            .info(ins)
            .used_registers()
            .iter()
            .filter(|u| {
                matches!(
                    u.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
            })
            .map(|u| u.register().full_register())
            .collect();
        for r in written {
            regs.remove(&r);
        }
        if matches!(
            ins.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            let volatile: &[Register] = if self.inp.bitness == 64 {
                &[
                    Register::RAX,
                    Register::RCX,
                    Register::RDX,
                    Register::R8,
                    Register::R9,
                    Register::R10,
                    Register::R11,
                ]
            } else {
                &[Register::EAX, Register::ECX, Register::EDX]
            };
            for r in volatile {
                regs.remove(r);
            }
            // Vector registers are caller-saved except xmm6-15 on x64; drop lane tracking conservatively.
            regs.retain(|_, v| !matches!(v, Tracked::Lanes(_)));
        }
        if let Some((r, v)) = set {
            regs.insert(r, v);
        }
    }

    /// Forward dataflow of tracked register values over the CFG. The meet keeps
    /// only facts that hold identically on every visited predecessor; the
    /// iteration is bounded.
    fn block_entry_states(
        &mut self,
        start: u32,
        blocks: &[(u32, Vec<u32>)],
        succ_map: &BTreeMap<u32, Vec<u32>>,
        insns: &BTreeMap<u32, Instruction>,
    ) -> BTreeMap<u32, HashMap<Register, Tracked>> {
        let mut preds: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (b, succs) in succ_map {
            for s in succs {
                preds.entry(*s).or_default().push(*b);
            }
        }
        let body: BTreeMap<u32, &Vec<u32>> = blocks.iter().map(|(s, l)| (*s, l)).collect();
        let mut out: BTreeMap<u32, HashMap<Register, Tracked>> = BTreeMap::new();
        let mut entry: BTreeMap<u32, HashMap<Register, Tracked>> = BTreeMap::new();
        let mut work: VecDeque<u32> = blocks.iter().map(|(s, _)| *s).collect();
        let mut budget = blocks.len().saturating_mul(16).max(64);
        while let Some(b) = work.pop_front() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let mut state: Option<HashMap<Register, Tracked>> = None;
            if b != start {
                for p in preds.get(&b).into_iter().flatten() {
                    if let Some(o) = out.get(p) {
                        state = Some(match state {
                            None => o.clone(),
                            Some(mut s) => {
                                s.retain(|k, v| o.get(k) == Some(v));
                                s
                            }
                        });
                    }
                }
            }
            let state = state.unwrap_or_default();
            let mut regs = state.clone();
            for rva in body.get(&b).into_iter().flat_map(|l| l.iter()) {
                let ins = insns[rva];
                self.transfer(&ins, &mut regs);
            }
            entry.insert(b, state);
            if out.get(&b) != Some(&regs) {
                out.insert(b, regs);
                for s in succ_map.get(&b).into_iter().flatten() {
                    if !work.contains(s) {
                        work.push_back(*s);
                    }
                }
            }
        }
        entry
    }

    /// Builds blocks, per-instruction facts and canonical tokens for one function.
    fn build(
        &mut self,
        start: u32,
        rec: Recovered,
    ) -> (FunctionEvidence, FunctionAux, Vec<(u32, &'static str)>) {
        let rvas: Vec<u32> = rec.insns.keys().copied().collect();
        let mut seeds: Vec<(u32, &'static str)> = Vec::new();

        // ---- blocks
        let mut blocks: Vec<(u32, Vec<u32>)> = Vec::new();
        let mut prev: Option<(u32, Instruction)> = None;
        for &rva in &rvas {
            let ins = rec.insns[&rva];
            let new_block = match prev {
                None => true,
                Some((p, pins)) => {
                    rec.leaders.contains(&rva)
                        || p + pins.len() as u32 != rva
                        || is_terminator_flow(pins.flow_control())
                        || pins.is_invalid()
                        || self.is_noreturn_call(&pins)
                }
            };
            if new_block {
                blocks.push((rva, Vec::new()));
            }
            if let Some(b) = blocks.last_mut() {
                b.1.push(rva);
            }
            prev = Some((rva, ins));
        }
        let block_starts: BTreeSet<u32> = blocks.iter().map(|b| b.0).collect();

        let mut block_ev: Vec<BlockEvidence> = Vec::new();
        let mut succ_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (bstart, list) in &blocks {
            let last = *list.last().unwrap_or(bstart);
            let ins = rec.insns[&last];
            let next = last + ins.len() as u32;
            let tail = rec.tail_sites.contains(&last);
            let (term, mut succ): (&str, Vec<u32>) = if ins.is_invalid() {
                ("invalid", vec![])
            } else {
                match ins.flow_control() {
                    FlowControl::Return => ("ret", vec![]),
                    FlowControl::ConditionalBranch => {
                        let mut s = vec![next];
                        if !tail && let Some(t) = self.branch_target(&ins) {
                            s.push(t);
                        }
                        ("jcc", s)
                    }
                    FlowControl::UnconditionalBranch if tail => ("tail_jmp", vec![]),
                    FlowControl::UnconditionalBranch => {
                        ("jmp", self.branch_target(&ins).into_iter().collect())
                    }
                    FlowControl::IndirectBranch => ("indirect_jmp", vec![]),
                    FlowControl::Interrupt | FlowControl::Exception => ("interrupt", vec![]),
                    _ if self.is_noreturn_call(&ins) => ("noreturn_call", vec![]),
                    _ => match rec.run_end.get(&last) {
                        Some(reason) if !rec.insns.contains_key(&next) => (*reason, vec![]),
                        _ => ("fallthrough", vec![next]),
                    },
                }
            };
            succ.retain(|s| block_starts.contains(s));
            succ.dedup();
            let end = next;
            block_ev.push(BlockEvidence {
                id: bb_id(*bstart),
                start: *bstart,
                end,
                instruction_count: list.len() as u32,
                terminator: term.to_string(),
                successors: succ.clone(),
            });
            succ_map.insert(*bstart, succ);
        }

        // ---- canonical block order: DFS preorder from the entry block
        let mut order: Vec<u32> = Vec::new();
        let mut index: HashMap<u32, u32> = HashMap::new();
        let mut back_edges = 0u32;
        if block_starts.contains(&start) {
            let mut on_stack: BTreeSet<u32> = BTreeSet::new();
            let mut stack: Vec<(u32, usize)> = vec![(start, 0)];
            index.insert(start, 0);
            order.push(start);
            on_stack.insert(start);
            while let Some(&(b, i)) = stack.last() {
                let succs = &succ_map[&b];
                if i < succs.len() {
                    let s = succs[i];
                    if let Some(top) = stack.last_mut() {
                        top.1 += 1;
                    }
                    if let std::collections::hash_map::Entry::Vacant(e) = index.entry(s) {
                        e.insert(order.len() as u32);
                        order.push(s);
                        on_stack.insert(s);
                        stack.push((s, 0));
                    } else if on_stack.contains(&s) {
                        back_edges += 1;
                    }
                } else {
                    on_stack.remove(&b);
                    stack.pop();
                }
            }
        }
        for &b in &block_starts {
            if let std::collections::hash_map::Entry::Vacant(e) = index.entry(b) {
                e.insert(order.len() as u32);
                order.push(b);
            }
        }
        let mut cfg_edges: Vec<(u32, u32)> = Vec::new();
        for (b, succs) in &succ_map {
            for s in succs {
                cfg_edges.push((index[b], index[s]));
            }
        }
        cfg_edges.sort_unstable();

        // ---- per-instruction facts (rva order, register tracking reset per block)
        let mut tokens_by_rva: BTreeMap<u32, String> = BTreeMap::new();
        let mut call_sites = Vec::new();
        let mut address_refs = Vec::new();
        let mut table_stores = Vec::new();
        let mut constants = Vec::new();
        let mut sensitive = Vec::new();
        let mut import_thunk = None;
        let single_insn = rvas.len() == 1;
        let entry_states = self.block_entry_states(start, &blocks, &succ_map, &rec.insns);
        for (bstart, list) in &blocks {
            let mut regs: HashMap<Register, Tracked> =
                entry_states.get(bstart).cloned().unwrap_or_default();
            for &rva in list {
                let ins = rec.insns[&rva];
                let len = ins.len() as u32;
                self.mark_covered(rva, len);
                let tail = rec.tail_sites.contains(&rva);
                tokens_by_rva.insert(rva, self.token(&ins, tail));
                if ins.is_invalid() {
                    continue;
                }
                let flow = ins.flow_control();
                let mn = ins.mnemonic();
                let mem_t = self.mem_target(&ins);
                let site = ins_id(rva);

                // generic address references and constants
                let is_transfer = matches!(
                    flow,
                    FlowControl::IndirectCall | FlowControl::IndirectBranch
                );
                let mut refs: Vec<u32> = Vec::new();
                if let Some(t) = mem_t
                    && !is_transfer
                {
                    refs.push(t);
                }
                for i in 0..ins.op_count() {
                    if is_imm(ins.op_kind(i)) {
                        let v = ins.immediate(i);
                        match self.va_to_rva(v).filter(|_| v > 0xffff) {
                            Some(t) => refs.push(t),
                            None => {
                                let n = norm_imm(v);
                                if n >= 0x100 {
                                    constants.push(ConstantUse {
                                        id: site.clone(),
                                        site: rva,
                                        value: n,
                                    });
                                }
                            }
                        }
                    }
                }
                for t in refs {
                    let (kind, target) = self.classify_ref(t);
                    if kind == "code"
                        && matches!(mn, Mnemonic::Lea | Mnemonic::Mov | Mnemonic::Push)
                    {
                        seeds.push((t, "address_taken"));
                    }
                    address_refs.push(AddressRef {
                        id: site.clone(),
                        site: rva,
                        target_rva: t,
                        kind: kind.into(),
                        target,
                    });
                }
                if let Some(cat) = sensitive_category(&ins) {
                    sensitive.push(SensitiveInstruction {
                        id: site.clone(),
                        site: rva,
                        mnemonic: format!("{mn:?}").to_ascii_lowercase(),
                        category: cat.into(),
                    });
                }

                // control transfers
                let op0_reg = (ins.op_count() > 0 && ins.op_kind(0) == OpKind::Register)
                    .then(|| ins.op_register(0).full_register());
                match flow {
                    FlowControl::Call => match self.branch_target(&ins) {
                        Some(t) if self.is_exec(t) => {
                            let via = self.thunk_import(t).map(|s| s.id.clone());
                            call_sites.push(CallSite {
                                id: site.clone(),
                                site: rva,
                                kind: "direct".into(),
                                target: Some(fn_id(t)),
                                via_thunk: via,
                            });
                            seeds.push((t, "call_target"));
                        }
                        _ => {
                            call_sites.push(CallSite {
                                id: site.clone(),
                                site: rva,
                                kind: "direct_outside_code".into(),
                                target: None,
                                via_thunk: None,
                            });
                            self.unresolved(
                                rva,
                                len,
                                "call_outside_code",
                                "direct call target is not in executable data".into(),
                            );
                        }
                    },
                    FlowControl::IndirectCall => {
                        if let Some(slot) = self.iat_import(mem_t) {
                            call_sites.push(CallSite {
                                id: site.clone(),
                                site: rva,
                                kind: "import".into(),
                                target: Some(slot.id.clone()),
                                via_thunk: None,
                            });
                        } else {
                            match op0_reg.and_then(|r| regs.get(&r)).cloned() {
                                Some(Tracked::Import(id)) => call_sites.push(CallSite {
                                    id: site.clone(),
                                    site: rva,
                                    kind: "import_via_register".into(),
                                    target: Some(id),
                                    via_thunk: None,
                                }),
                                Some(Tracked::Func(f)) => call_sites.push(CallSite {
                                    id: site.clone(),
                                    site: rva,
                                    kind: "direct_via_register".into(),
                                    target: Some(fn_id(f)),
                                    via_thunk: None,
                                }),
                                _ => {
                                    call_sites.push(CallSite {
                                        id: site.clone(),
                                        site: rva,
                                        kind: "indirect".into(),
                                        target: None,
                                        via_thunk: None,
                                    });
                                    self.coverage.indirect_calls_unresolved += 1;
                                    self.unresolved(
                                        rva,
                                        len,
                                        "indirect_call",
                                        "call target computed at run time".into(),
                                    );
                                }
                            }
                        }
                    }
                    FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch if tail => {
                        if let Some(t) = self.branch_target(&ins) {
                            let via = self.thunk_import(t).map(|s| s.id.clone());
                            call_sites.push(CallSite {
                                id: site.clone(),
                                site: rva,
                                kind: "tail_direct".into(),
                                target: Some(fn_id(t)),
                                via_thunk: via,
                            });
                            seeds.push((t, "tail_call_target"));
                        }
                    }
                    FlowControl::IndirectBranch => {
                        let slot_id =
                            self.iat_import(mem_t)
                                .map(|s| s.id.clone())
                                .or_else(|| match op0_reg.and_then(|r| regs.get(&r)) {
                                    Some(Tracked::Import(id)) => Some(id.clone()),
                                    _ => None,
                                });
                        match slot_id {
                            Some(id) => {
                                if rva == start && single_insn {
                                    import_thunk = Some(id.clone());
                                }
                                call_sites.push(CallSite {
                                    id: site.clone(),
                                    site: rva,
                                    kind: "tail_import".into(),
                                    target: Some(id),
                                    via_thunk: None,
                                });
                            }
                            None => {
                                self.coverage.indirect_jumps_unresolved += 1;
                                self.unresolved(
                                    rva,
                                    len,
                                    "indirect_jump",
                                    "jump target computed at run time (e.g. jump table)".into(),
                                );
                            }
                        }
                    }
                    _ => {}
                }

                // table stores: [reg+disp] <- known function address(es)
                if ins.op_count() == 2 && ins.op_kind(0) == OpKind::Memory {
                    let base = ins.memory_base();
                    if base != Register::None
                        && base != Register::RIP
                        && base != Register::EIP
                        && ins.memory_index() == Register::None
                    {
                        let disp = self.signed_disp(&ins);
                        let src_val = match ins.op_kind(1) {
                            OpKind::Register => {
                                regs.get(&ins.op_register(1).full_register()).cloned()
                            }
                            k if is_imm(k) && mn == Mnemonic::Mov => self
                                .va_to_rva(ins.immediate(1))
                                .filter(|t| self.is_exec(*t))
                                .map(Tracked::Func),
                            _ => None,
                        };
                        let mut stores: Vec<(i64, u32)> = Vec::new();
                        match (mn, src_val) {
                            (Mnemonic::Mov, Some(Tracked::Func(f))) => stores.push((disp, f)),
                            (
                                Mnemonic::Movups
                                | Mnemonic::Movdqu
                                | Mnemonic::Movaps
                                | Mnemonic::Movdqa
                                | Mnemonic::Vmovups
                                | Mnemonic::Vmovdqu,
                                Some(Tracked::Lanes(l)),
                            ) if self.inp.bitness == 64 => {
                                for (i, lane) in l.iter().enumerate() {
                                    if let Some(f) = lane {
                                        stores.push((disp + 8 * i as i64, *f));
                                    }
                                }
                            }
                            (Mnemonic::Movq, Some(Tracked::Lanes([Some(f), _]))) => {
                                stores.push((disp, f))
                            }
                            _ => {}
                        }
                        for (d, f) in stores {
                            table_stores.push(TableStore {
                                id: site.clone(),
                                site: rva,
                                displacement: d,
                                function: fn_id(f),
                            });
                        }
                    }
                }

                // "rep stos" filling consecutive slots with one function address
                // (e.g. every DRIVER_OBJECT MajorFunction entry set to one handler).
                if matches!(mn, Mnemonic::Stosq | Mnemonic::Stosd) && ins.has_rep_prefix() {
                    let step: i64 = if mn == Mnemonic::Stosq { 8 } else { 4 };
                    if let (
                        Some(Tracked::Func(f)),
                        Some(Tracked::Offset(d)),
                        Some(Tracked::Const(n)),
                    ) = (
                        regs.get(&Register::RAX),
                        regs.get(&Register::RDI),
                        regs.get(&Register::RCX),
                    ) {
                        for i in 0..(*n).min(64) as i64 {
                            table_stores.push(TableStore {
                                id: site.clone(),
                                site: rva,
                                displacement: d + step * i,
                                function: fn_id(*f),
                            });
                        }
                    }
                }

                self.transfer(&ins, &mut regs);
            }
        }

        // ---- canonical token stream and raw digest
        let mut tokens = Vec::new();
        let mut raw = Vec::new();
        for b in &order {
            if let Some((_, list)) = blocks.iter().find(|(s, _)| s == b) {
                tokens.push(format!("B{}", index[b]));
                for rva in list {
                    tokens.push(tokens_by_rva[rva].clone());
                    if let Some(off) = self.inp.hdr.rva_to_offset(*rva) {
                        let len = rec.insns[rva].len();
                        if let Some(bytes) = self.inp.bytes.get(off..off + len) {
                            raw.extend_from_slice(bytes);
                        }
                    }
                }
            }
        }
        let extent_end = rec
            .insns
            .iter()
            .map(|(r, i)| r + i.len() as u32)
            .max()
            .unwrap_or(start);
        let byte_count: u32 = rec.insns.values().map(|i| i.len() as u32).sum();
        let returns = block_ev.iter().filter(|b| b.terminator == "ret").count() as u32;
        if rec.truncated {
            self.coverage.truncated_functions += 1;
        }
        self.coverage.instructions += rec.insns.len() as u64;
        let ev = FunctionEvidence {
            id: fn_id(start),
            rva: start,
            extent_end,
            discovery: Vec::new(),
            pdata_end: self.inp.pdata.get(&start).copied(),
            instruction_count: rec.insns.len() as u32,
            byte_count,
            raw_digest: sha256_hex(&raw),
            blocks: block_ev,
            call_sites,
            address_refs,
            table_stores,
            constants,
            sensitive_instructions: sensitive,
            import_thunk,
            truncated: rec.truncated,
        };
        let aux = FunctionAux {
            tokens,
            cfg_edges,
            block_count: blocks.len() as u32,
            back_edges,
            returns,
        };
        (ev, aux, seeds)
    }
}

pub fn recover_functions(inp: &DisasmInput<'_>, cfg: &AnalysisConfig) -> DisasmOutput {
    let mut ctx = Ctx::new(inp, cfg);
    let mut warnings = Vec::new();
    let mut discovery: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::new();
    let mut known: BTreeSet<u32> = BTreeSet::new();
    let mut queue: VecDeque<u32> = VecDeque::new();

    let mut initial: Vec<(u32, &'static str)> = inp.seeds.clone();
    initial.extend(inp.pdata.keys().map(|&b| (b, "pdata")));
    initial.sort();
    for (rva, why) in initial {
        if !ctx.is_exec(rva) {
            ctx.unresolved(
                rva,
                0,
                "seed_outside_code",
                format!("{why} address is not in executable data"),
            );
            continue;
        }
        discovery.entry(rva).or_default().insert(why);
        if known.insert(rva) {
            queue.push_back(rva);
        }
    }
    let mut known_ranges: BTreeMap<u32, u32> = inp.pdata.clone();
    for pieces in inp.chunks.values() {
        known_ranges.extend(pieces.iter().copied());
    }
    let mut done: BTreeSet<u32> = BTreeSet::new();
    let mut built: Vec<(FunctionEvidence, FunctionAux)> = Vec::new();
    while let Some(start) = queue.pop_front() {
        if !done.insert(start) {
            continue;
        }
        if built.len() >= cfg.max_functions {
            ctx.unresolved(
                start,
                0,
                "analysis_limit",
                format!("function limit {} reached", cfg.max_functions),
            );
            warnings.push(format!(
                "function recovery stopped at the limit of {} functions",
                cfg.max_functions
            ));
            break;
        }
        let rec = ctx.recover(start, &known);
        let (ev, aux, seeds) = ctx.build(start, rec);
        for (t, why) in seeds {
            if !ctx.is_exec(t) {
                continue;
            }
            // A jump that lands in the middle of a known function (or one of its
            // chained pieces) is not the start of a new function.
            if why == "tail_call_target"
                && let Some((&begin, &end)) = known_ranges.range(..=t).next_back()
                && t > begin
                && t < end
            {
                ctx.unresolved(
                    t,
                    0,
                    "jump_into_function",
                    format!("jump target inside the function piece at {begin:#x}"),
                );
                continue;
            }
            discovery.entry(t).or_default().insert(why);
            if known.insert(t) {
                queue.push_back(t);
            }
        }
        built.push((ev, aux));
    }
    built.sort_by_key(|(f, _)| f.rva);

    // Overlap check: a function start inside another function's instructions.
    let starts: BTreeSet<u32> = built.iter().map(|(f, _)| f.rva).collect();
    for (f, _) in &built {
        for b in &f.blocks {
            if let Some(&inner) = starts.range(b.start + 1..b.end).next() {
                ctx.unresolved(
                    inner,
                    0,
                    "overlapping_function",
                    format!("function start lies inside block {} of {}", b.id, f.id),
                );
            }
        }
    }

    let (mut functions, mut aux) = (Vec::new(), Vec::new());
    for (mut f, a) in built {
        f.discovery = discovery
            .get(&f.rva)
            .map(|s| s.iter().map(|x| x.to_string()).collect())
            .unwrap_or_default();
        functions.push(f);
        aux.push(a);
    }

    // Coverage of executable bytes and large undecoded regions.
    let mut uncovered_runs: Vec<(u32, u32)> = Vec::new();
    for r in &ctx.exec {
        let data = inp
            .bytes
            .get(r.raw_ptr..r.raw_ptr + r.covered.len())
            .unwrap_or(&[]);
        let mut run_start: Option<usize> = None;
        for (i, &c) in r.covered.iter().enumerate() {
            let byte = data.get(i).copied().unwrap_or(0);
            if c {
                ctx.coverage.decoded_bytes += 1;
            } else if matches!(byte, 0xcc | 0x90 | 0x00) {
                ctx.coverage.uncovered_padding_bytes += 1;
            } else {
                ctx.coverage.uncovered_other_bytes += 1;
            }
            let other = !c && !matches!(byte, 0xcc | 0x90 | 0x00);
            match (other, run_start) {
                (true, None) => run_start = Some(i),
                (false, Some(s)) => {
                    if i - s >= 16 {
                        uncovered_runs.push((r.start + s as u32, (i - s) as u32));
                    }
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = run_start
            && r.covered.len() - s >= 16
        {
            uncovered_runs.push((r.start + s as u32, (r.covered.len() - s) as u32));
        }
    }
    for (rva, size) in uncovered_runs {
        ctx.unresolved(
            rva,
            size,
            "uncovered_code",
            format!("{size} non-padding executable bytes not reached by recovery"),
        );
    }
    if ctx.unresolved_dropped > 0 {
        warnings.push(format!(
            "{} unresolved-region records dropped (limit {})",
            ctx.unresolved_dropped, cfg.max_unresolved_records
        ));
    }
    ctx.coverage.functions = functions.len() as u32;
    DisasmOutput {
        functions,
        aux,
        coverage: ctx.coverage,
        unresolved: ctx.unresolved.into_values().collect(),
        warnings,
    }
}
