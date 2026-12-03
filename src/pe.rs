//! Bounded PE/COFF header validation (own code, checked arithmetic) followed by
//! goblin-based extraction of imports, exports, exception and debug data.
//!
//! Headers are validated *before* goblin sees the file so that obviously
//! malformed inputs are rejected with precise errors, and goblin is called
//! under catch_unwind as defence in depth.

use crate::config::AnalysisConfig;
use crate::error::{DgError, Result};
use crate::util::sanitize_str;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const MACHINE_I386: u16 = 0x014c;
pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_ARM64: u16 = 0xaa64;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_SECURITY: usize = 4;

#[derive(Debug, Clone)]
pub struct RawSection {
    pub index: u16,
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
}

impl RawSection {
    pub fn is_executable(&self) -> bool {
        self.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0
    }
    /// Raw bytes backing the section (already bounds-checked at parse time).
    pub fn data<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let start = self.raw_ptr as usize;
        let end = start + self.raw_size as usize;
        bytes.get(start..end).unwrap_or(&[])
    }
    /// Number of bytes mapped from the file (raw data clipped to virtual size).
    pub fn mapped_len(&self) -> u32 {
        if self.virtual_size == 0 {
            self.raw_size
        } else {
            self.raw_size.min(self.virtual_size)
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DataDir {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct PeHeaders {
    pub e_lfanew: u32,
    pub machine: u16,
    pub number_of_sections: u16,
    pub timestamp: u32,
    pub size_of_optional_header: u16,
    pub coff_characteristics: u16,
    pub magic: u16,
    pub is_64: bool,
    pub linker_major: u8,
    pub linker_minor: u8,
    pub entry_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub os_major: u16,
    pub os_minor: u16,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub checksum_offset: usize,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub data_dirs: Vec<DataDir>,
    pub sections: Vec<RawSection>,
}

impl PeHeaders {
    pub fn data_dir(&self, idx: usize) -> DataDir {
        self.data_dirs.get(idx).copied().unwrap_or_default()
    }

    pub fn section_for_rva(&self, rva: u32) -> Option<&RawSection> {
        self.sections.iter().find(|s| {
            let span = s.virtual_size.max(s.raw_size) as u64;
            (rva as u64) >= s.virtual_address as u64
                && (rva as u64) < s.virtual_address as u64 + span
        })
    }

    /// Maps an RVA to a file offset when the byte is backed by file data.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        let s = self.section_for_rva(rva)?;
        let delta = rva - s.virtual_address;
        if delta < s.raw_size {
            Some(s.raw_ptr as usize + delta as usize)
        } else {
            None
        }
    }

    pub fn offset_to_rva(&self, off: usize) -> Option<u32> {
        self.sections.iter().find_map(|s| {
            let start = s.raw_ptr as usize;
            let end = start + s.raw_size as usize;
            if off >= start && off < end {
                Some(s.virtual_address + (off - start) as u32)
            } else {
                None
            }
        })
    }
}

fn rd_u8(b: &[u8], off: usize) -> Result<u8> {
    b.get(off)
        .copied()
        .ok_or_else(|| DgError::MalformedPe(format!("read past end of file at offset {off:#x}")))
}

fn rd_u16(b: &[u8], off: usize) -> Result<u16> {
    let s = off.checked_add(2).and_then(|e| b.get(off..e));
    s.map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| DgError::MalformedPe(format!("read past end of file at offset {off:#x}")))
}

fn rd_u32(b: &[u8], off: usize) -> Result<u32> {
    let s = off.checked_add(4).and_then(|e| b.get(off..e));
    s.map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| DgError::MalformedPe(format!("read past end of file at offset {off:#x}")))
}

fn rd_u64(b: &[u8], off: usize) -> Result<u64> {
    Ok(rd_u32(b, off)? as u64 | ((rd_u32(b, off + 4)? as u64) << 32))
}

/// Validates DOS/COFF/optional headers and the section table.
pub fn parse_headers(bytes: &[u8], cfg: &AnalysisConfig) -> Result<PeHeaders> {
    if bytes.is_empty() {
        return Err(DgError::EmptyInput);
    }
    if bytes.len() < 64 {
        return Err(DgError::NotPe(format!(
            "{} bytes is too small for a DOS header",
            bytes.len()
        )));
    }
    if &bytes[0..2] != b"MZ" {
        return Err(DgError::NotPe("missing MZ signature".into()));
    }
    let e_lfanew = rd_u32(bytes, 0x3c)?;
    let pe_off = e_lfanew as usize;
    if pe_off.checked_add(24).is_none_or(|end| end > bytes.len()) {
        return Err(DgError::MalformedPe(format!(
            "e_lfanew {e_lfanew:#x} points outside the file"
        )));
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(DgError::NotPe("missing PE\\0\\0 signature".into()));
    }
    let coff = pe_off + 4;
    let machine = rd_u16(bytes, coff)?;
    let number_of_sections = rd_u16(bytes, coff + 2)?;
    let timestamp = rd_u32(bytes, coff + 4)?;
    let size_of_optional_header = rd_u16(bytes, coff + 16)?;
    let coff_characteristics = rd_u16(bytes, coff + 18)?;
    if number_of_sections == 0 {
        return Err(DgError::MalformedPe("image has no sections".into()));
    }
    if number_of_sections as usize > cfg.max_sections {
        return Err(DgError::MalformedPe(format!(
            "section count {number_of_sections} exceeds the limit of {}",
            cfg.max_sections
        )));
    }
    let opt = coff + 20;
    let magic = rd_u16(bytes, opt)?;
    let is_64 = match magic {
        0x10b => false,
        0x20b => true,
        other => {
            return Err(DgError::MalformedPe(format!(
                "unknown optional header magic {other:#x}"
            )));
        }
    };
    let fixed_len: usize = if is_64 { 112 } else { 96 };
    if (size_of_optional_header as usize) < fixed_len {
        return Err(DgError::MalformedPe(format!(
            "optional header size {size_of_optional_header:#x} is smaller than the fixed fields ({fixed_len:#x})"
        )));
    }
    let opt_end = opt + size_of_optional_header as usize;
    if opt_end > bytes.len() {
        return Err(DgError::MalformedPe(
            "optional header extends past end of file".into(),
        ));
    }
    let linker_major = rd_u8(bytes, opt + 2)?;
    let linker_minor = rd_u8(bytes, opt + 3)?;
    let entry_rva = rd_u32(bytes, opt + 16)?;
    let image_base = if is_64 {
        rd_u64(bytes, opt + 24)?
    } else {
        rd_u32(bytes, opt + 28)? as u64
    };
    let section_alignment = rd_u32(bytes, opt + 32)?;
    let file_alignment = rd_u32(bytes, opt + 36)?;
    let os_major = rd_u16(bytes, opt + 40)?;
    let os_minor = rd_u16(bytes, opt + 42)?;
    let size_of_image = rd_u32(bytes, opt + 56)?;
    let size_of_headers = rd_u32(bytes, opt + 60)?;
    let checksum_offset = opt + 64;
    let checksum = rd_u32(bytes, checksum_offset)?;
    let subsystem = rd_u16(bytes, opt + 68)?;
    let dll_characteristics = rd_u16(bytes, opt + 70)?;
    let (nrva_off, dd_off) = if is_64 {
        (opt + 108, opt + 112)
    } else {
        (opt + 92, opt + 96)
    };
    let declared_dirs = rd_u32(bytes, nrva_off)?;
    let room = (opt_end - dd_off) / 8;
    let n_dirs = (declared_dirs as usize).min(16).min(room);
    let mut data_dirs = Vec::with_capacity(n_dirs);
    for i in 0..n_dirs {
        data_dirs.push(DataDir {
            rva: rd_u32(bytes, dd_off + i * 8)?,
            size: rd_u32(bytes, dd_off + i * 8 + 4)?,
        });
    }
    if size_of_image == 0 || size_of_image > cfg.max_size_of_image {
        return Err(DgError::MalformedPe(format!(
            "SizeOfImage {size_of_image:#x} is zero or exceeds the limit of {:#x}",
            cfg.max_size_of_image
        )));
    }

    let sec_table = opt_end;
    let sec_end = (number_of_sections as usize)
        .checked_mul(40)
        .and_then(|n| n.checked_add(sec_table))
        .ok_or_else(|| DgError::MalformedPe("section table size overflows".into()))?;
    if sec_end > bytes.len() {
        return Err(DgError::MalformedPe(
            "section table extends past end of file".into(),
        ));
    }
    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for i in 0..number_of_sections as usize {
        let o = sec_table + i * 40;
        let raw_name = &bytes[o..o + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = sanitize_str(&String::from_utf8_lossy(&raw_name[..name_end]), 16);
        let virtual_size = rd_u32(bytes, o + 8)?;
        let virtual_address = rd_u32(bytes, o + 12)?;
        let raw_size = rd_u32(bytes, o + 16)?;
        let raw_ptr = rd_u32(bytes, o + 20)?;
        let characteristics = rd_u32(bytes, o + 36)?;
        let raw_end = raw_ptr.checked_add(raw_size).ok_or_else(|| {
            DgError::MalformedPe(format!("section {i} raw pointer + size overflows 32 bits"))
        })?;
        if raw_size > 0 && raw_end as usize > bytes.len() {
            return Err(DgError::MalformedPe(format!(
                "section {i} ({name}) raw data [{raw_ptr:#x}, {raw_end:#x}) exceeds file size {:#x}",
                bytes.len()
            )));
        }
        if virtual_address
            .checked_add(virtual_size.max(raw_size))
            .is_none()
        {
            return Err(DgError::MalformedPe(format!(
                "section {i} virtual range overflows 32 bits"
            )));
        }
        sections.push(RawSection {
            index: i as u16,
            name,
            virtual_address,
            virtual_size,
            raw_size,
            raw_ptr,
            characteristics,
        });
    }

    Ok(PeHeaders {
        e_lfanew,
        machine,
        number_of_sections,
        timestamp,
        size_of_optional_header,
        coff_characteristics,
        magic,
        is_64,
        linker_major,
        linker_minor,
        entry_rva,
        image_base,
        section_alignment,
        file_alignment,
        os_major,
        os_minor,
        size_of_image,
        size_of_headers,
        checksum,
        checksum_offset,
        subsystem,
        dll_characteristics,
        data_dirs,
        sections,
    })
}

/// Standard PE image checksum (as computed by CheckSumMappedFile).
pub fn compute_checksum(bytes: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        if i == checksum_offset {
            i += 4;
            continue;
        }
        let lo = bytes[i] as u64;
        let hi = if i + 1 < bytes.len() {
            bytes[i + 1] as u64
        } else {
            0
        };
        sum += lo | (hi << 8);
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32 & 0xffff).wrapping_add(bytes.len() as u32)
}

pub fn machine_name(m: u16) -> &'static str {
    match m {
        MACHINE_I386 => "x86",
        MACHINE_AMD64 => "x86-64",
        MACHINE_ARM64 => "arm64",
        0x01c4 => "arm (thumb-2)",
        0xa641 => "arm64ec",
        0x0200 => "ia64",
        _ => "unknown",
    }
}

pub fn subsystem_name(s: u16) -> &'static str {
    match s {
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        16 => "windows_boot_application",
        _ => "unknown",
    }
}

pub fn coff_flags(c: u16) -> Vec<String> {
    let table: &[(u16, &str)] = &[
        (0x0001, "relocs_stripped"),
        (0x0002, "executable_image"),
        (0x0020, "large_address_aware"),
        (0x0100, "32bit_machine"),
        (0x0200, "debug_stripped"),
        (0x1000, "system"),
        (0x2000, "dll"),
    ];
    table
        .iter()
        .filter(|(b, _)| c & b != 0)
        .map(|(_, n)| n.to_string())
        .collect()
}

pub fn dll_flags(c: u16) -> Vec<String> {
    let table: &[(u16, &str)] = &[
        (0x0020, "high_entropy_va"),
        (0x0040, "dynamic_base"),
        (0x0080, "force_integrity"),
        (0x0100, "nx_compat"),
        (0x0200, "no_isolation"),
        (0x0400, "no_seh"),
        (0x1000, "appcontainer"),
        (0x2000, "wdm_driver"),
        (0x4000, "guard_cf"),
    ];
    table
        .iter()
        .filter(|(b, _)| c & b != 0)
        .map(|(_, n)| n.to_string())
        .collect()
}

pub fn section_flags(c: u32) -> Vec<String> {
    let table: &[(u32, &str)] = &[
        (IMAGE_SCN_CNT_CODE, "code"),
        (IMAGE_SCN_CNT_INITIALIZED_DATA, "initialized_data"),
        (IMAGE_SCN_CNT_UNINITIALIZED_DATA, "uninitialized_data"),
        (IMAGE_SCN_MEM_DISCARDABLE, "discardable"),
        (IMAGE_SCN_MEM_NOT_PAGED, "not_paged"),
        (IMAGE_SCN_MEM_EXECUTE, "execute"),
        (IMAGE_SCN_MEM_READ, "read"),
        (IMAGE_SCN_MEM_WRITE, "write"),
    ];
    table
        .iter()
        .filter(|(b, _)| c & b != 0)
        .map(|(_, n)| n.to_string())
        .collect()
}

/// Data obtained through goblin.
#[derive(Debug, Default)]
pub struct GoblinData {
    /// (dll, name, ordinal, IAT slot RVA)
    pub imports: Vec<(String, Option<String>, Option<u16>, u32)>,
    /// (name, rva, forwarder)
    pub exports: Vec<(Option<String>, u32, Option<String>)>,
    /// x64 RUNTIME_FUNCTION entries (begin, end, root begin). Compilers split one
    /// function into several entries linked by "chained" unwind info; root is the
    /// begin address of the entry the chain leads back to (itself if not chained).
    pub pdata: Vec<(u32, u32, u32)>,
    pub pdb_path: Option<String>,
    pub warnings: Vec<String>,
}

/// For x64 unwind info flagged UNW_FLAG_CHAININFO, the begin address of the
/// parent RUNTIME_FUNCTION stored after the unwind codes. Bounds-checked.
fn chained_parent(bytes: &[u8], hdr: &PeHeaders, unwind_rva: u32) -> Option<u32> {
    let off = hdr.rva_to_offset(unwind_rva)?;
    let flags = bytes.get(off)? >> 3;
    if flags & 0x4 == 0 {
        return None;
    }
    let codes = *bytes.get(off + 2)? as usize;
    let parent = off + 4 + 2 * ((codes + 1) & !1);
    rd_u32(bytes, parent).ok()
}

/// Resolves chained entries to their root, following at most 32 links.
pub fn resolve_chains(entries: &mut [(u32, u32, u32)]) {
    let parent: std::collections::BTreeMap<u32, u32> =
        entries.iter().map(|&(b, _, p)| (b, p)).collect();
    for e in entries.iter_mut() {
        let mut root = e.2;
        for _ in 0..32 {
            match parent.get(&root) {
                Some(&p) if p != root => root = p,
                _ => break,
            }
        }
        // A chain that points at a missing entry is treated as its own root.
        e.2 = if parent.contains_key(&root) {
            root
        } else {
            e.0
        };
    }
}

pub fn goblin_extract(bytes: &[u8], hdr: &PeHeaders, cfg: &AnalysisConfig) -> Result<GoblinData> {
    use goblin::pe::{PE, options::ParseOptions};
    let mut opts = ParseOptions::default();
    opts.parse_attribute_certificates = false;
    opts.parse_tls_data = false;
    opts.parse_resources = false;
    let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let pe = PE::parse_with_opts(bytes, &opts).map_err(|e| e.to_string())?;
        let mut out = GoblinData::default();
        if pe.imports.len() > cfg.max_imports {
            return Err(format!(
                "{} imports exceed the limit of {}",
                pe.imports.len(),
                cfg.max_imports
            ));
        }
        for imp in &pe.imports {
            let dll = sanitize_str(&imp.dll.to_ascii_lowercase(), 64);
            let by_ordinal = imp.rva == 0 && imp.name.starts_with("ORDINAL ");
            let (name, ordinal) = if by_ordinal {
                (None, Some(imp.ordinal))
            } else {
                (Some(sanitize_str(&imp.name, 128)), None)
            };
            let slot =
                u32::try_from(imp.offset).map_err(|_| "import slot offset overflow".to_string())?;
            out.imports.push((dll, name, ordinal, slot));
        }
        if pe.exports.len() > cfg.max_exports {
            return Err(format!(
                "{} exports exceed the limit of {}",
                pe.exports.len(),
                cfg.max_exports
            ));
        }
        for exp in &pe.exports {
            let fwd = exp
                .reexport
                .as_ref()
                .map(|r| sanitize_str(&format!("{r:?}"), 128));
            let rva = u32::try_from(exp.rva).unwrap_or(u32::MAX);
            out.exports
                .push((exp.name.map(|n| sanitize_str(n, 128)), rva, fwd));
        }
        if hdr.machine == MACHINE_AMD64
            && let Some(exc) = &pe.exception_data
        {
            for (i, f) in exc.functions().enumerate() {
                if i >= cfg.max_pdata_entries {
                    out.warnings.push(format!(
                        "exception directory truncated at {} entries",
                        cfg.max_pdata_entries
                    ));
                    break;
                }
                match f {
                    Ok(rf) if rf.end_address > rf.begin_address => out.pdata.push((
                        rf.begin_address,
                        rf.end_address,
                        chained_parent(bytes, hdr, rf.unwind_info_address)
                            .unwrap_or(rf.begin_address),
                    )),
                    Ok(_) => out
                        .warnings
                        .push("exception directory entry with empty range ignored".into()),
                    Err(e) => {
                        out.warnings
                            .push(format!("exception directory parse stopped: {e}"));
                        break;
                    }
                }
            }
        }
        if let Some(dbg) = &pe.debug_data
            && let Some(cv) = &dbg.codeview_pdb70_debug_info
        {
            let end = cv
                .filename
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(cv.filename.len());
            out.pdb_path = Some(sanitize_str(
                &String::from_utf8_lossy(&cv.filename[..end]),
                260,
            ));
        }
        Ok(out)
    }));
    match parsed {
        Ok(Ok(d)) => Ok(d),
        Ok(Err(msg)) => Err(DgError::MalformedPe(format!(
            "goblin: {}",
            sanitize_str(&msg, 300)
        ))),
        Err(_) => Err(DgError::MalformedPe(
            "PE parser panicked on this input (contained)".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tiny_and_non_mz() {
        let cfg = AnalysisConfig::default();
        assert!(matches!(parse_headers(&[], &cfg), Err(DgError::EmptyInput)));
        assert!(matches!(
            parse_headers(&[0u8; 10], &cfg),
            Err(DgError::NotPe(_))
        ));
        assert!(matches!(
            parse_headers(&[0u8; 128], &cfg),
            Err(DgError::NotPe(_))
        ));
    }

    #[test]
    fn rejects_e_lfanew_out_of_range() {
        let mut b = vec![0u8; 128];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        assert!(matches!(
            parse_headers(&b, &AnalysisConfig::default()),
            Err(DgError::MalformedPe(_))
        ));
    }
}
