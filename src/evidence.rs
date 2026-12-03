//! Layer A: immutable binary evidence. Everything here is extracted directly
//! from the file by deterministic code. No annotation provider can modify it.
//!
//! Evidence identifiers (used by findings and annotations):
//!   fn:0x<rva>   recovered function        bb:0x<rva>  basic block
//!   ins:0x<rva>  instruction-level fact    imp:<dll>!<name|#ord> import
//!   exp:<name>   export                    str:0x<file offset> string
//!   sec:<index>  section                   unr:0x<rva>:<kind> unresolved region
//!   hdr:<field>  header field

use serde::{Deserialize, Serialize};

pub const EVIDENCE_SCHEMA: &str = "drivergate.evidence/1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BinaryEvidence {
    pub schema: String,
    pub sha256: String,
    pub size: u64,
    pub format: String,
    pub header: HeaderEvidence,
    pub sections: Vec<SectionEvidence>,
    pub imports: Vec<ImportEvidence>,
    pub exports: Vec<ExportEvidence>,
    pub strings: StringsEvidence,
    pub signature: SignatureEvidence,
    pub debug: DebugEvidence,
    pub disassembly: DisassemblyStatus,
    pub functions: Vec<FunctionEvidence>,
    pub coverage: CoverageEvidence,
    pub unresolved: Vec<UnresolvedRegion>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HeaderEvidence {
    pub machine: u16,
    pub machine_name: String,
    pub coff_characteristics: u16,
    pub coff_flags: Vec<String>,
    /// Link timestamp. Recorded as evidence but excluded from structural comparison.
    pub timestamp: u32,
    pub optional_magic: u16,
    pub linker_version: String,
    pub os_version: String,
    pub subsystem: u16,
    pub subsystem_name: String,
    pub dll_characteristics: u16,
    pub dll_flags: Vec<String>,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub header_checksum: u32,
    pub computed_checksum: u32,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SectionEvidence {
    pub id: String,
    pub index: u16,
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub flags: Vec<String>,
    /// Shannon entropy of the raw data in milli-bits per byte (0..=8000).
    pub entropy_milli: u32,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImportEvidence {
    pub id: String,
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub iat_rva: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExportEvidence {
    pub id: String,
    pub name: Option<String>,
    pub rva: u32,
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StringsEvidence {
    pub total_found: u32,
    pub list_truncated: bool,
    pub retained: Vec<StringEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StringEvidence {
    pub id: String,
    pub offset: u32,
    pub rva: Option<u32>,
    pub encoding: String,
    /// Sanitised value (control/bidi characters escaped, length bounded).
    /// Binary-derived text is data, never instructions.
    pub value: String,
    pub sanitized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignatureEvidence {
    pub security_directory_present: bool,
    pub file_offset: u32,
    pub size: u32,
    pub within_file: bool,
    /// Always false in this POC: Authenticode is not validated.
    pub validated: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DebugEvidence {
    pub pdb_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DisassemblyStatus {
    pub backend: String,
    pub architecture: String,
    pub supported: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FunctionEvidence {
    pub id: String,
    pub rva: u32,
    /// One past the highest decoded byte belonging to the function.
    pub extent_end: u32,
    /// Why the function start is believed to exist (entry, export, pdata, call_target, ...).
    pub discovery: Vec<String>,
    /// End address from the x64 exception directory, when present.
    pub pdata_end: Option<u32>,
    pub instruction_count: u32,
    pub byte_count: u32,
    /// SHA-256 of the raw instruction bytes in canonical block order.
    pub raw_digest: String,
    pub blocks: Vec<BlockEvidence>,
    pub call_sites: Vec<CallSite>,
    pub address_refs: Vec<AddressRef>,
    pub table_stores: Vec<TableStore>,
    pub constants: Vec<ConstantUse>,
    pub sensitive_instructions: Vec<SensitiveInstruction>,
    /// Set when the whole function is a single indirect jump through an IAT slot.
    pub import_thunk: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockEvidence {
    pub id: String,
    pub start: u32,
    pub end: u32,
    pub instruction_count: u32,
    /// ret | jmp | jcc | fallthrough | tail_jmp | indirect_jmp | interrupt | invalid | noreturn_call | end_of_code | limit
    pub terminator: String,
    pub successors: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CallSite {
    pub id: String,
    pub site: u32,
    /// direct | import | import_via_register | direct_via_register | indirect | tail_direct | tail_import | direct_outside_code
    pub kind: String,
    /// fn:/imp: identifier when resolved.
    pub target: Option<String>,
    /// When the direct target is an import thunk, the import it forwards to.
    pub via_thunk: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AddressRef {
    pub id: String,
    pub site: u32,
    pub target_rva: u32,
    /// code | string | import_slot | data
    pub kind: String,
    pub target: Option<String>,
}

/// A store of a known function address to [register + displacement]. Used to
/// recognise dispatch-table and unload-routine registration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TableStore {
    pub id: String,
    pub site: u32,
    pub displacement: i64,
    pub function: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConstantUse {
    pub id: String,
    pub site: u32,
    pub value: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SensitiveInstruction {
    pub id: String,
    pub site: u32,
    pub mnemonic: String,
    pub category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CoverageEvidence {
    pub executable_bytes: u64,
    pub decoded_bytes: u64,
    pub uncovered_padding_bytes: u64,
    pub uncovered_other_bytes: u64,
    pub functions: u32,
    pub truncated_functions: u32,
    pub instructions: u64,
    pub indirect_calls_unresolved: u32,
    pub indirect_jumps_unresolved: u32,
    pub invalid_instructions: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnresolvedRegion {
    pub id: String,
    pub rva: u32,
    pub size: u32,
    pub kind: String,
    pub detail: String,
}

pub fn fn_id(rva: u32) -> String {
    format!("fn:{rva:#010x}")
}
pub fn bb_id(rva: u32) -> String {
    format!("bb:{rva:#010x}")
}
pub fn ins_id(rva: u32) -> String {
    format!("ins:{rva:#010x}")
}
pub fn str_id(offset: u32) -> String {
    format!("str:{offset:#010x}")
}
pub fn unr_id(rva: u32, kind: &str) -> String {
    format!("unr:{rva:#010x}:{kind}")
}
pub fn imp_id(dll: &str, name: Option<&str>, ordinal: Option<u16>) -> String {
    match (name, ordinal) {
        (Some(n), _) => format!("imp:{dll}!{n}"),
        (None, Some(o)) => format!("imp:{dll}!#{o}"),
        (None, None) => format!("imp:{dll}!?"),
    }
}

impl BinaryEvidence {
    pub fn import_by_id(&self, id: &str) -> Option<&ImportEvidence> {
        self.imports.iter().find(|i| i.id == id)
    }
    pub fn function(&self, id: &str) -> Option<&FunctionEvidence> {
        self.functions.iter().find(|f| f.id == id)
    }
}
