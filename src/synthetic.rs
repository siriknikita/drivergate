//! Safely constructed malformed PE fixtures, generated in memory from a
//! benign reference image (Experiment E). These are byte-level corruptions
//! of headers and tables; none of them is executable code of interest.

use crate::config::AnalysisConfig;

#[derive(Debug, Clone)]
pub enum Expect {
    /// Analysis must fail with one of these error kinds.
    Error(&'static [&'static str]),
    /// Analysis must succeed and record at least one warning.
    AnalysisWithWarning,
    /// Analysis must succeed with disassembly marked unsupported.
    Unsupported,
    /// Either a controlled error or a successful analysis is acceptable;
    /// the requirement is no panic and bounded time.
    Controlled,
}

pub struct MalformedCase {
    pub name: &'static str,
    pub description: &'static str,
    pub bytes: Vec<u8>,
    pub expect: Expect,
    pub config: AnalysisConfig,
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    if off + 2 <= b.len() {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    if off + 4 <= b.len() {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn rd_u16(b: &[u8], off: usize) -> usize {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
        .unwrap_or(0)
}

fn rd_u32(b: &[u8], off: usize) -> usize {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
        .unwrap_or(0)
}

/// Builds the malformed-input suite from a valid PE32+ reference image.
pub fn malformed_cases(reference: &[u8]) -> Vec<MalformedCase> {
    let d = AnalysisConfig::default;
    let e = rd_u32(reference, 0x3c);
    let coff = e + 4;
    let opt = coff + 20;
    let size_opt = rd_u16(reference, coff + 16);
    let sec = opt + size_opt;
    let is64 = rd_u16(reference, opt) == 0x20b;
    let dd = if is64 { opt + 112 } else { opt + 96 };
    let text_raw_size = rd_u32(reference, sec + 16);
    let text_raw_ptr = rd_u32(reference, sec + 20);
    let entry = rd_u32(reference, opt + 16);
    let entry_off = {
        let va = rd_u32(reference, sec + 12);
        text_raw_ptr + entry.saturating_sub(va)
    };
    let patch = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = reference.to_vec();
        f(&mut b);
        b
    };
    let mut noise = reference.to_vec();
    let mut x: u32 = 0x1234_5678;
    for i in text_raw_ptr..(text_raw_ptr + text_raw_size).min(noise.len()) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        noise[i] = (x & 0xff) as u8;
    }
    let mut small = d();
    small.max_file_size = 1024;
    vec![
        MalformedCase {
            name: "empty",
            description: "zero-length file",
            bytes: vec![],
            expect: Expect::Error(&["empty_input"]),
            config: d(),
        },
        MalformedCase {
            name: "one_byte",
            description: "single 'M' byte",
            bytes: vec![b'M'],
            expect: Expect::Error(&["not_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "text_file",
            description: "plain text, no MZ header",
            bytes: b"This is a plain text file and not a portable executable image at all....."
                .to_vec(),
            expect: Expect::Error(&["not_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "mz_only",
            description: "MZ signature followed by zeros",
            bytes: {
                let mut b = vec![0u8; 128];
                b[0] = b'M';
                b[1] = b'Z';
                b
            },
            expect: Expect::Error(&["not_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "truncated_64",
            description: "first 64 bytes of the reference",
            bytes: reference[..64.min(reference.len())].to_vec(),
            expect: Expect::Error(&["malformed_pe", "not_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "truncated_512",
            description: "first 512 bytes (headers only)",
            bytes: reference[..512.min(reference.len())].to_vec(),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "truncated_half",
            description: "first half of the reference",
            bytes: reference[..reference.len() / 2].to_vec(),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "e_lfanew_out_of_range",
            description: "e_lfanew = 0xFFFFFFF0",
            bytes: patch(&|b| put_u32(b, 0x3c, 0xffff_fff0)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "too_many_sections",
            description: "NumberOfSections = 65535",
            bytes: patch(&|b| put_u16(b, coff + 2, 0xffff)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "zero_sections",
            description: "NumberOfSections = 0",
            bytes: patch(&|b| put_u16(b, coff + 2, 0)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "section_raw_overflow",
            description: "PointerToRawData + SizeOfRawData overflows 32 bits",
            bytes: patch(&|b| {
                put_u32(b, sec + 20, 0xffff_ff00);
                put_u32(b, sec + 16, 0x200);
            }),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "section_beyond_eof",
            description: "SizeOfRawData = 0x7FFF0000",
            bytes: patch(&|b| put_u32(b, sec + 16, 0x7fff_0000)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "bad_optional_magic",
            description: "optional header magic 0x1234",
            bytes: patch(&|b| put_u16(b, opt, 0x1234)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "optional_header_too_small",
            description: "SizeOfOptionalHeader = 0x10",
            bytes: patch(&|b| put_u16(b, coff + 16, 0x10)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "huge_size_of_image",
            description: "SizeOfImage = 0xFFFFFFFF",
            bytes: patch(&|b| put_u32(b, opt + 56, 0xffff_ffff)),
            expect: Expect::Error(&["malformed_pe"]),
            config: d(),
        },
        MalformedCase {
            name: "import_directory_garbage",
            description: "import directory RVA points far outside the image",
            bytes: patch(&|b| {
                put_u32(b, dd + 8, 0x7fff_fff0);
                put_u32(b, dd + 12, 0x100);
            }),
            expect: Expect::Controlled,
            config: d(),
        },
        MalformedCase {
            name: "exception_directory_garbage",
            description: "exception directory with absurd size",
            bytes: patch(&|b| {
                put_u32(b, dd + 24, 0x1000);
                put_u32(b, dd + 28, 0x7fff_0000);
            }),
            expect: Expect::Controlled,
            config: d(),
        },
        MalformedCase {
            name: "entry_outside_code",
            description: "AddressOfEntryPoint = 0x7FFFFFF0",
            bytes: patch(&|b| put_u32(b, opt + 16, 0x7fff_fff0)),
            expect: Expect::AnalysisWithWarning,
            config: d(),
        },
        MalformedCase {
            name: "code_noise",
            description: ".text overwritten with deterministic pseudo-random bytes",
            bytes: noise,
            expect: Expect::Controlled,
            config: d(),
        },
        MalformedCase {
            name: "jump_to_self",
            description: "entry point replaced by 'jmp $' (EB FE)",
            bytes: patch(&|b| {
                if entry_off + 2 <= b.len() {
                    b[entry_off] = 0xeb;
                    b[entry_off + 1] = 0xfe;
                }
            }),
            expect: Expect::Controlled,
            config: d(),
        },
        MalformedCase {
            name: "arm64_machine",
            description: "machine field patched to ARM64 (0xAA64)",
            bytes: patch(&|b| put_u16(b, coff, 0xaa64)),
            expect: Expect::Unsupported,
            config: d(),
        },
        MalformedCase {
            name: "oversized_input",
            description: "reference analysed with max_file_size = 1024",
            bytes: reference.to_vec(),
            expect: Expect::Error(&["input_too_large"]),
            config: small,
        },
    ]
}
