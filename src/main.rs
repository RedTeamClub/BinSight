use std::env;
use std::fs;
use std::process;

#[derive(Debug, PartialEq)]
pub enum BinFormat {
    PE,
    ELF,
    Unknown,
}

#[derive(Debug)]
pub struct SecurityReport {
    pub path: String,
    pub format: BinFormat,
    pub arch: String,
    pub aslr_or_pie: bool,
    pub nx_or_dep: bool,
    pub cfg_or_relro: bool,
    pub stack_canary_or_no_seh: bool,
    pub signed_or_stripped: bool,
    pub rwe_sections: Vec<String>,
    pub hardening_score: u32,
}

fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u16_end(b: &[u8], off: usize, le: bool) -> Option<u16> {
    b.get(off..off + 2).map(|s| {
        if le { u16::from_le_bytes([s[0], s[1]]) } else { u16::from_be_bytes([s[0], s[1]]) }
    })
}

fn u32_end(b: &[u8], off: usize, le: bool) -> Option<u32> {
    b.get(off..off + 4).map(|s| {
        if le { u32::from_le_bytes([s[0], s[1], s[2], s[3]]) } else { u32::from_be_bytes([s[0], s[1], s[2], s[3]]) }
    })
}

fn u64_end(b: &[u8], off: usize, le: bool) -> Option<u64> {
    b.get(off..off + 8).map(|s| {
        if le {
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        } else {
            u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        }
    })
}

pub fn analyze_pe(path: &str, data: &[u8]) -> Option<SecurityReport> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32_le(data, 0x3C)? as usize;
    if data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff_off = pe_off + 4;
    let machine = u16_le(data, coff_off)?;
    let num_sections = u16_le(data, coff_off + 2)? as usize;
    let opt_size = u16_le(data, coff_off + 16)? as usize;
    let opt_off = coff_off + 20;
    let magic = u16_le(data, opt_off)?;
    let is_pe32_plus = magic == 0x20B;

    let arch = match machine {
        0x8664 => "x86_64",
        0x014C => "x86",
        0xAA64 => "ARM64",
        _ => "Other",
    }
    .to_string();

    let dll_chars = u16_le(data, opt_off + 70).unwrap_or(0);
    let aslr = (dll_chars & 0x0040) != 0; // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    let nx = (dll_chars & 0x0100) != 0; // IMAGE_DLLCHARACTERISTICS_NX_COMPAT
    let no_seh = (dll_chars & 0x0400) != 0; // IMAGE_DLLCHARACTERISTICS_NO_SEH
    let cfg = (dll_chars & 0x4000) != 0; // IMAGE_DLLCHARACTERISTICS_GUARD_CF

    // Security DataDirectory (index 4): offset 128 in PE32, 144 in PE32+
    let sec_dir_off = opt_off + if is_pe32_plus { 144 } else { 128 };
    let sec_rva = u32_le(data, sec_dir_off).unwrap_or(0);
    let sec_size = u32_le(data, sec_dir_off + 4).unwrap_or(0);
    let signed = sec_rva > 0 && sec_size > 0;

    let mut rwe_sections = Vec::new();
    let sec_table = opt_off + opt_size;
    for i in 0..num_sections {
        let s_off = sec_table + i * 40;
        if s_off + 40 > data.len() {
            break;
        }
        let chars = u32_le(data, s_off + 36).unwrap_or(0);
        // IMAGE_SCN_MEM_EXECUTE (0x20000000) | IMAGE_SCN_MEM_WRITE (0x80000000)
        if (chars & 0xA000_0000) == 0xA000_0000 {
            let name_bytes = &data[s_off..s_off + 8];
            let name = String::from_utf8_lossy(name_bytes).trim_end_matches('\0').to_string();
            rwe_sections.push(name);
        }
    }

    let mut score = 0u32;
    if aslr { score += 25; }
    if nx { score += 25; }
    if cfg { score += 20; }
    if no_seh || is_pe32_plus { score += 15; }
    if signed { score += 15; }
    if !rwe_sections.is_empty() {
        score = score.saturating_sub(20);
    }

    Some(SecurityReport {
        path: path.to_string(),
        format: BinFormat::PE,
        arch,
        aslr_or_pie: aslr,
        nx_or_dep: nx,
        cfg_or_relro: cfg,
        stack_canary_or_no_seh: no_seh || is_pe32_plus,
        signed_or_stripped: signed,
        rwe_sections,
        hardening_score: score,
    })
}

pub fn analyze_elf(path: &str, data: &[u8]) -> Option<SecurityReport> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let is_64 = data[4] == 2;
    let le = data[5] == 1;
    let e_type = u16_end(data, 16, le)?;
    let e_machine = u16_end(data, 18, le)?;
    let pie = e_type == 3; // ET_DYN

    let arch = match e_machine {
        0x3E => "x86_64",
        0x03 => "x86",
        0xB7 => "ARM64",
        0x28 => "ARM",
        _ => "Other",
    }
    .to_string();

    let (phoff, phentsize, phnum) = if is_64 {
        (
            u64_end(data, 32, le)? as usize,
            u16_end(data, 54, le)? as usize,
            u16_end(data, 56, le)? as usize,
        )
    } else {
        (
            u32_end(data, 28, le)? as usize,
            u16_end(data, 42, le)? as usize,
            u16_end(data, 44, le)? as usize,
        )
    };

    let mut nx = true; // default if GNU_STACK absent on modern ABIs, checked explicitly below
    let mut relro = false;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + phentsize > data.len() || phentsize < 8 {
            break;
        }
        let p_type = u32_end(data, off, le).unwrap_or(0);
        let p_flags = if is_64 {
            u32_end(data, off + 4, le).unwrap_or(0)
        } else {
            u32_end(data, off + 24, le).unwrap_or(0)
        };
        if p_type == 0x6474_E551 {
            // PT_GNU_STACK: PF_X = 1
            nx = (p_flags & 1) == 0;
        } else if p_type == 0x6474_E552 {
            // PT_GNU_RELRO
            relro = true;
        }
    }

    let canary = data.windows(16).any(|w| w == b"__stack_chk_fail");

    let mut score = 0u32;
    if pie { score += 30; }
    if nx { score += 25; }
    if relro { score += 25; }
    if canary { score += 20; }

    Some(SecurityReport {
        path: path.to_string(),
        format: BinFormat::ELF,
        arch,
        aslr_or_pie: pie,
        nx_or_dep: nx,
        cfg_or_relro: relro,
        stack_canary_or_no_seh: canary,
        signed_or_stripped: false,
        rwe_sections: Vec::new(),
        hardening_score: score,
    })
}

pub fn analyze_bytes(path: &str, data: &[u8]) -> SecurityReport {
    if let Some(pe) = analyze_pe(path, data) {
        return pe;
    }
    if let Some(elf) = analyze_elf(path, data) {
        return elf;
    }
    SecurityReport {
        path: path.to_string(),
        format: BinFormat::Unknown,
        arch: "Unknown".to_string(),
        aslr_or_pie: false,
        nx_or_dep: false,
        cfg_or_relro: false,
        stack_canary_or_no_seh: false,
        signed_or_stripped: false,
        rwe_sections: Vec::new(),
        hardening_score: 0,
    }
}

fn print_report(rep: &SecurityReport, json_mode: bool) {
    if json_mode {
        println!(
            "{{\"path\":\"{}\",\"format\":\"{:?}\",\"arch\":\"{}\",\"aslr_or_pie\":{},\"nx_or_dep\":{},\"cfg_or_relro\":{},\"canary_or_noseh\":{},\"signed\":{},\"rwe_sections\":{:?},\"hardening_score\":{}}}",
            rep.path.replace('\\', "\\\\"),
            rep.format,
            rep.arch,
            rep.aslr_or_pie,
            rep.nx_or_dep,
            rep.cfg_or_relro,
            rep.stack_canary_or_no_seh,
            rep.signed_or_stripped,
            rep.rwe_sections,
            rep.hardening_score
        );
        return;
    }
    println!("BinSight Security Report: {}", rep.path);
    println!("  Format           : {:?} ({})", rep.format, rep.arch);
    println!("  ASLR / PIE       : {}", rep.aslr_or_pie);
    println!("  DEP / NX         : {}", rep.nx_or_dep);
    println!("  CFG / RELRO      : {}", rep.cfg_or_relro);
    println!("  Canary / No-SEH  : {}", rep.stack_canary_or_no_seh);
    println!("  Signed (PE)      : {}", rep.signed_or_stripped);
    println!("  RWE Sections     : {:?}", rep.rwe_sections);
    println!("  Hardening Score  : {}/100", rep.hardening_score);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: binsight <binary_path> [--json]");
        process::exit(1);
    }
    let json_mode = args.iter().any(|a| a == "--json");
    let path = &args[1];
    let data = fs::read(path).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {}", path, e);
        process::exit(1);
    });
    let rep = analyze_bytes(path, &data);
    print_report(&rep, json_mode);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pe_mitigations_and_rwe_section() {
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80usize;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // x86_64
        buf[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        buf[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // opt size
        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        // ASLR (0x40) | NX (0x100) | CFG (0x4000)
        buf[opt + 70..opt + 72].copy_from_slice(&0x4140u16.to_le_bytes());
        // Section 0 at opt + 240
        let sec = opt + 240;
        buf[sec..sec + 5].copy_from_slice(b".evil");
        buf[sec + 36..sec + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes()); // RWE

        let rep = analyze_bytes("sample.exe", &buf);
        assert_eq!(rep.format, BinFormat::PE);
        assert_eq!(rep.arch, "x86_64");
        assert!(rep.aslr_or_pie);
        assert!(rep.nx_or_dep);
        assert!(rep.cfg_or_relro);
        assert_eq!(rep.rwe_sections, vec![".evil"]);
    }

    #[test]
    fn parses_elf_pie_nx_relro_and_canary() {
        let mut buf = vec![0u8; 256];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // little endian
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        buf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
        // Phdr 0: PT_GNU_STACK non-exec (flags=6)
        buf[64..68].copy_from_slice(&0x6474_E551u32.to_le_bytes());
        buf[68..72].copy_from_slice(&6u32.to_le_bytes());
        // Phdr 1: PT_GNU_RELRO
        buf[120..124].copy_from_slice(&0x6474_E552u32.to_le_bytes());
        // Stack canary symbol
        buf[190..206].copy_from_slice(b"__stack_chk_fail");

        let rep = analyze_bytes("sample.elf", &buf);
        assert_eq!(rep.format, BinFormat::ELF);
        assert!(rep.aslr_or_pie);
        assert!(rep.nx_or_dep);
        assert!(rep.cfg_or_relro);
        assert!(rep.stack_canary_or_no_seh);
        assert_eq!(rep.hardening_score, 100);
    }
}
