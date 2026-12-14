use std::io::{Read, Seek, SeekFrom};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFormat {
    Coff,
    StaticLibrary,
    RustLibrary,
    Archive,
    RustMetadata,
    Pdb,
    Bitcode,
    Elf,
    ElfObject,
    MachO,
    JavaClass,
    Dex,
    Wasm,
    Script,
    Rar,
    SevenZip,
    Gzip,
    Xz,
    Bzip2,
    Zstd,
    Tar,
    WordZip,
    ExcelZip,
    PowerPointZip,
    Jar,
    Apk,
    Epub,
    Pdf,
    Png,
    Jpeg,
    Gif,
    Webp,
    Tiff,
    Compound,
    Sqlite,
    ChromiumIndex,
    Json,
    Log,
    Empty,
}

use FileFormat::*;

const PROFILES: &[(FileFormat, &str, &[&str])] = &[
    (Coff, "COFF object", &["obj", "o", "iobj", "exp"]),
    (StaticLibrary, "Static library", &["lib", "a"]),
    (RustLibrary, "Rust library", &["rlib", "lib", "a"]),
    (Archive, "ar archive", &["ar", "deb"]),
    (RustMetadata, "Rust metadata", &["rmeta"]),
    (Pdb, "PDB", &["pdb", "ipdb"]),
    (Bitcode, "LLVM bitcode", &["bc", "ll", "o", "obj", "iobj"]),
    (Elf, "ELF binary", &["elf", "so", "out", "axf", "ko", "bin"]),
    (ElfObject, "ELF object", &["o", "obj", "ko"]),
    (MachO, "Mach-O", &["macho", "dylib", "bundle", "o", "bin"]),
    (JavaClass, "Java class", &["class"]),
    (Dex, "Android DEX", &["dex"]),
    (Wasm, "WebAssembly", &["wasm"]),
    (
        Script,
        "Script",
        &[
            "sh", "bash", "zsh", "fish", "py", "pyw", "pl", "rb", "js", "mjs", "ps1", "bat", "cmd",
            "lua", "awk", "php",
        ],
    ),
    (Rar, "RAR", &["rar", "cbr"]),
    (SevenZip, "7-Zip", &["7z", "cb7"]),
    (Gzip, "Gzip", &["gz", "tgz", "svgz"]),
    (Xz, "XZ", &["xz", "txz"]),
    (Bzip2, "Bzip2", &["bz2", "tbz", "tbz2"]),
    (Zstd, "Zstandard", &["zst", "tzst"]),
    (Tar, "TAR", &["tar"]),
    (
        WordZip,
        "Word ZIP",
        &["docx", "docm", "dotx", "dotm", "zip"],
    ),
    (
        ExcelZip,
        "Excel ZIP",
        &["xlsx", "xlsm", "xltx", "xltm", "xlsb", "xlam", "zip"],
    ),
    (
        PowerPointZip,
        "PowerPoint ZIP",
        &["pptx", "pptm", "ppsx", "ppsm", "potx", "potm", "zip"],
    ),
    (
        Jar,
        "Java ZIP",
        &["jar", "war", "ear", "aar", "jmod", "zip"],
    ),
    (Apk, "Android APK", &["apk", "zip"]),
    (Epub, "EPUB", &["epub", "zip"]),
    (Pdf, "PDF", &["pdf"]),
    (Png, "PNG", &["png", "apng"]),
    (Jpeg, "JPEG", &["jpeg", "jpg", "jpe", "jfif"]),
    (Gif, "GIF", &["gif"]),
    (Webp, "WebP", &["webp"]),
    (Tiff, "TIFF", &["tif", "tiff", "dng", "nef", "arw", "cr2"]),
    (
        Compound,
        "Compound document",
        &[
            "msi", "msp", "mst", "doc", "dot", "xls", "xlt", "ppt", "pps", "pot", "msg", "vsd",
            "pub", "suo", "ole", "cfb", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm",
        ],
    ),
    (
        Sqlite,
        "SQLite",
        &["db", "db3", "sqlite", "sqlite3", "sqlitedb"],
    ),
    (ChromiumIndex, "Cache index", &[""]),
    (
        Json,
        "JSON",
        &["json", "har", "webmanifest", "map", "ipynb", "geojson"],
    ),
    (Log, "Text log", &["log", "txt", "out", "err"]),
    (Empty, "Empty", &[]),
];

impl FileFormat {
    fn profile(self) -> (&'static str, &'static [&'static str]) {
        PROFILES
            .iter()
            .find(|&&(format, _, _)| format == self)
            .map(|&(_, label, extensions)| (label, extensions))
            .expect("recognized format has a profile")
    }

    pub fn label(self) -> &'static str {
        self.profile().0
    }

    pub fn accepts_extension(self, extension: &str) -> bool {
        self.profile().1.contains(&extension)
            || matches!(self, MachO | Elf | Script | Sqlite) && extension.is_empty()
    }

    pub fn is_build_artifact(self) -> bool {
        matches!(
            self,
            Coff | StaticLibrary | RustLibrary | RustMetadata | Pdb | Bitcode | ElfObject
        )
    }

    pub fn is_zip_subtype(self) -> bool {
        matches!(self, WordZip | ExcelZip | PowerPointZip | Jar | Apk | Epub)
    }

    pub fn is_active(self) -> bool {
        matches!(
            self,
            Elf | MachO | JavaClass | Dex | Wasm | Script | Jar | Apk
        )
    }
}

pub fn extension(path: &str) -> &str {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    name.rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map_or("", |(_, ext)| ext)
}

pub fn expected_format(ext: &str) -> Option<&'static str> {
    PROFILES
        .iter()
        .find(|&&(kind, _, known)| {
            !matches!(
                kind,
                Log | Script | Json | Sqlite | ChromiumIndex | Bitcode | MachO | Archive | Compound
            ) && known.contains(&ext)
        })
        .map(|&(_, label, _)| label)
}

const SIGNATURES: &[(FileFormat, usize, &[u8])] = &[
    (Rar, 14, b"Rar!\x1A\x07\x00"),
    (Rar, 16, b"Rar!\x1A\x07\x01\x00"),
    (SevenZip, 32, b"7z\xBC\xAF\x27\x1C"),
    (Gzip, 18, b"\x1F\x8B\x08"),
    (Xz, 24, b"\xFD7zXZ\x00"),
    (Bzip2, 10, b"BZh"),
    (Zstd, 6, b"\x28\xB5\x2F\xFD"),
    (Pdf, 8, b"%PDF-"),
    (Png, 24, b"\x89PNG\r\n\x1A\n\x00\x00\x00\x0DIHDR"),
    (Jpeg, 4, b"\xFF\xD8\xFF"),
    (Gif, 13, b"GIF87a"),
    (Gif, 13, b"GIF89a"),
    (Tiff, 8, b"II\x2A\x00"),
    (Tiff, 8, b"MM\x00\x2A"),
    (Compound, 512, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
    (Wasm, 8, b"\x00asm\x01\x00\x00\x00"),
    (Dex, 112, b"dex\n"),
    (Bitcode, 8, b"BC\xC0\xDE"),
    (Bitcode, 20, b"\xDE\xC0\x17\x0B"),
];

pub fn inspect_non_pe(
    reader: &mut (impl Read + Seek),
    bytes: &[u8],
    len: u64,
) -> Option<FileFormat> {
    if len == 0 {
        Some(Empty)
    } else if bytes.starts_with(b"!<arch>\n") {
        Some(inspect_ar(reader, len))
    } else if bytes.starts_with(b"!<thin>\n") {
        Some(Archive)
    } else if is_coff(bytes, len) {
        Some(Coff)
    } else if is_rust_metadata(bytes) {
        Some(RustMetadata)
    } else if is_pdb(bytes, len) {
        Some(Pdb)
    } else if let Some(format) = binary_image(bytes, len) {
        Some(format)
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some(Webp)
    } else if bytes.len() >= 512 && bytes.get(257..262) == Some(b"ustar") {
        Some(Tar)
    } else if bytes.len() >= 100 && bytes.starts_with(b"SQLite format 3\0") {
        let page_size = u16::from_be_bytes([bytes[16], bytes[17]]);
        (page_size == 1 || (page_size >= 512 && page_size.is_power_of_two())).then_some(Sqlite)
    } else if bytes.len() >= 368
        && u32_at(bytes, 0) == 0xC103_CAC3
        && u32_at(bytes, 4) == 0x0003_0000
    {
        let slots = match u32_at(bytes, 28) {
            0 => 65_536,
            slots => u64::from(slots),
        };
        (slots.is_power_of_two() && u64::from(u32_at(bytes, 8)) <= slots && 368 + slots * 4 == len)
            .then_some(ChromiumIndex)
    } else if let Some(&(format, _, _)) = SIGNATURES
        .iter()
        .find(|&&(_, min_len, magic)| len >= min_len as u64 && bytes.starts_with(magic))
    {
        Some(format)
    } else {
        inspect_text(bytes, len)
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn is_coff(bytes: &[u8], len: u64) -> bool {
    const BIGOBJ: &[u8] = b"\xC7\xA1\xBA\xD1\xEE\xBA\xA9\x4B\xAF\x20\xFA\xF6\x6A\xA4\xDC\xB8";

    let known_machine = |id| {
        matches!(
            id,
            0x014C | 0x01C0 | 0x01C4 | 0x0200 | 0x8664 | 0xAA64 | 0xA641 | 0xA64E
        )
    };
    if bytes.len() < 20 {
        return false;
    }
    let (header_len, sections, symbols, symbol_count, symbol_width) =
        if bytes.starts_with(b"\x00\x00\xFF\xFF") {
            if !known_machine(u16_at(bytes, 6)) {
                return false;
            }
            if u16_at(bytes, 4) == 0 {
                let data_len = u32_at(bytes, 12) as u64;
                return data_len >= 3
                    && data_len + 20 == len
                    && bytes[20..]
                        .iter()
                        .filter(|&&byte| byte == 0)
                        .take(2)
                        .count()
                        == 2;
            }
            if bytes.len() < 56 || u16_at(bytes, 4) < 2 || bytes.get(12..28) != Some(BIGOBJ) {
                return false;
            }
            (
                56,
                u32_at(bytes, 44),
                u32_at(bytes, 48),
                u32_at(bytes, 52),
                20,
            )
        } else {
            if !known_machine(u16_at(bytes, 0))
                || u16_at(bytes, 16) != 0
                || u16_at(bytes, 18) & 0x2002 != 0
            {
                return false;
            }
            (
                20,
                u16_at(bytes, 2) as u32,
                u32_at(bytes, 8),
                u32_at(bytes, 12),
                18,
            )
        };
    let section_end = header_len as u64 + u64::from(sections) * 40;
    if sections == 0
        || section_end > len
        || (symbol_count > 0
            && (u64::from(symbols) < section_end
                || u64::from(symbols) + u64::from(symbol_count) * symbol_width > len))
    {
        return false;
    }
    let mut raw_sections = bytes[header_len..].chunks_exact(40).take(sections as usize);
    raw_sections.len() > 0
        && raw_sections.all(|section| {
            let size = u32_at(section, 16) as u64;
            let offset = u32_at(section, 20) as u64;
            section[..8].iter().any(|&byte| byte != 0)
                && (size == 0
                    || (offset >= section_end && offset + size <= len)
                    || (offset == 0 && u32_at(section, 36) & 0x80 != 0))
        })
}

fn is_rust_metadata(bytes: &[u8]) -> bool {
    bytes.len() >= 17 && is_rust_metadata_signature(bytes)
}

fn is_pdb(bytes: &[u8], len: u64) -> bool {
    if !bytes.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1ADS\0\0\0") || bytes.len() < 56 {
        return false;
    }
    let block_size = u32_at(bytes, 32);
    let blocks = u32_at(bytes, 40);
    block_size.is_power_of_two()
        && (512..=65_536).contains(&block_size)
        && blocks > 0
        && u64::from(blocks) * u64::from(block_size) <= len
}

fn binary_image(bytes: &[u8], len: u64) -> Option<FileFormat> {
    if bytes.starts_with(b"\x7FELF")
        && bytes.len() >= 52
        && bytes[6] == 1
        && (bytes[4] == 1 || (bytes[4] == 2 && len >= 64))
    {
        let kind = match bytes[5] {
            1 => u16_at(bytes, 16),
            2 => u16::from_be_bytes([bytes[16], bytes[17]]),
            _ => return None,
        };
        match kind {
            1 => return Some(ElfObject),
            2..=4 => return Some(Elf),
            _ => {}
        }
    }
    match bytes.get(..4)? {
        [0xFE, 0xED, 0xFA, 0xCE | 0xCF] | [0xCE | 0xCF, 0xFA, 0xED, 0xFE] if len >= 28 => {
            Some(MachO)
        }
        [0xCA, 0xFE, 0xBA, 0xBE] if bytes.len() >= 10 => {
            let major = u16::from_be_bytes([bytes[6], bytes[7]]);
            let cp_count = u16::from_be_bytes([bytes[8], bytes[9]]);
            if (45..=128).contains(&major) && cp_count > 0 {
                Some(JavaClass)
            } else {
                let slices = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
                ((1..=64).contains(&slices) && len >= 8 + u64::from(slices) * 20).then_some(MachO)
            }
        }
        _ => None,
    }
}

fn inspect_ar(reader: &mut (impl Read + Seek), len: u64) -> FileFormat {
    let mut offset = 8;
    let mut objects = 0;
    let mut rust_metadata = false;
    let mut prefix = [0; 512];
    for _ in 0..4096 {
        if offset == len {
            return if rust_metadata {
                RustLibrary
            } else if objects > 0 {
                StaticLibrary
            } else {
                Archive
            };
        }
        let mut header = [0; 60];
        if offset + 60 > len
            || read_at(reader, offset, &mut header).is_none()
            || header[58] != 0x60
            || header[59] != b'\n'
        {
            break;
        }
        let Some(size) = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|field| field.trim().parse::<u64>().ok())
        else {
            break;
        };
        let start = offset + 60;
        let Some(end) = start.checked_add(size) else {
            break;
        };
        if end > len {
            break;
        }
        offset = end + size % 2;
        let name = std::str::from_utf8(&header[..16]).unwrap_or("").trim_end();
        if matches!(name, "/" | "//" | "/SYM64/") || name.starts_with("__.SYMDEF") {
            continue;
        }
        let name_size = name
            .strip_prefix("#1/")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        if name_size >= size {
            break;
        }
        let size = size - name_size;
        let prefix_len = size.min(prefix.len() as u64) as usize;
        let data = &mut prefix[..prefix_len];
        if read_at(reader, start + name_size, data).is_none() {
            break;
        }
        let is_object = is_coff(data, size)
            || binary_image(data, size) == Some(ElfObject)
            || data.starts_with(b"BC\xC0\xDE");
        if name.trim_end_matches('/') == "lib.rmeta"
            && (is_rust_metadata(data)
                || (is_object && data.windows(8).any(is_rust_metadata_signature)))
        {
            rust_metadata = true;
        } else if is_object {
            objects += 1;
        } else {
            break;
        }
    }
    Archive
}

fn is_rust_metadata_signature(bytes: &[u8]) -> bool {
    bytes.starts_with(b"rust\0\0\0") && bytes[7] != 0
}

fn read_at(reader: &mut (impl Read + Seek), offset: u64, buffer: &mut [u8]) -> Option<()> {
    reader.seek(SeekFrom::Start(offset)).ok()?;
    reader.read_exact(buffer).ok()
}

pub fn is_zip(bytes: &[u8], len: u64) -> bool {
    (len >= 30 && bytes.starts_with(b"PK\x03\x04"))
        || (len >= 22 && bytes.starts_with(b"PK\x05\x06"))
}

pub fn zip_subtype(reader: &mut (impl Read + Seek), len: u64) -> Option<FileFormat> {
    let tail_len = len.min(65_557) as usize;
    let mut tail = vec![0; tail_len];
    read_at(reader, len - tail_len as u64, &mut tail)?;
    let end = tail
        .windows(4)
        .enumerate()
        .rev()
        .find_map(|(offset, magic)| {
            let entry = tail.get(offset..offset + 22)?;
            (magic == b"PK\x05\x06" && offset + 22 + u16_at(entry, 20) as usize == tail.len())
                .then_some(entry)
        })?;
    let count = u16_at(end, 10);
    let directory_size = u32_at(end, 12) as usize;
    let directory_offset = u32_at(end, 16) as u64;
    if count > 4096
        || directory_size > 1024 * 1024
        || directory_offset + directory_size as u64 > len
        || u16_at(end, 4) != 0
        || u16_at(end, 6) != 0
    {
        return None;
    }
    let mut directory = vec![0; directory_size];
    read_at(reader, directory_offset, &mut directory)?;
    let mut names = directory.as_slice();
    let (mut types, mut word, mut excel, mut ppt, mut jar, mut android, mut epub) =
        (false, false, false, false, false, false, false);
    for _ in 0..count {
        let header = names.get(..46)?;
        if !header.starts_with(b"PK\x01\x02") {
            return None;
        }
        let name_end = 46 + u16_at(header, 28) as usize;
        match names.get(46..name_end)? {
            b"[Content_Types].xml" => types = true,
            b"word/document.xml" => word = true,
            b"xl/workbook.xml" | b"xl/workbook.bin" => excel = true,
            b"ppt/presentation.xml" => ppt = true,
            b"META-INF/MANIFEST.MF" => jar = true,
            b"AndroidManifest.xml" => android = true,
            b"META-INF/container.xml" => epub = true,
            name if name.ends_with(b".class") => jar = true,
            _ => {}
        }
        names =
            names.get(name_end + u16_at(header, 30) as usize + u16_at(header, 32) as usize..)?;
    }
    if types && word {
        Some(WordZip)
    } else if types && excel {
        Some(ExcelZip)
    } else if types && ppt {
        Some(PowerPointZip)
    } else if android {
        Some(Apk)
    } else if epub {
        Some(Epub)
    } else if jar {
        Some(Jar)
    } else {
        None
    }
}

fn inspect_text(bytes: &[u8], len: u64) -> Option<FileFormat> {
    let complete = len == bytes.len() as u64;
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let first_line = bytes.split(|&byte| byte == b'\n').next()?;
    if first_line.starts_with(b"#!") && first_line[2..].contains(&b'/')
        || first_line.trim_ascii().eq_ignore_ascii_case(b"@echo off")
    {
        return Some(Script);
    }
    if !complete {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if matches!(text.as_bytes().first(), Some(b'{' | b'['))
        && serde_json::from_str::<serde_json::Value>(text).is_ok()
    {
        return Some(Json);
    }
    let mut lines = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .peekable();
    let first = lines.next()?;
    let starts_with_date = |line: &str| {
        let bytes = line.as_bytes();
        bytes.len() > 16
            && bytes[..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && matches!(bytes[10], b'T' | b' ')
            && bytes[5..7]
                .iter()
                .chain(&bytes[8..10])
                .all(u8::is_ascii_digit)
            && bytes[13] == b':'
            && !line.chars().any(|ch| ch.is_control() && ch != '\t')
    };
    (starts_with_date(first) && lines.peek().is_some() && lines.all(starts_with_date))
        .then_some(Log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn classify(bytes: &[u8]) -> Option<FileFormat> {
        inspect_non_pe(
            &mut Cursor::new(bytes),
            &bytes[..bytes.len().min(4096)],
            bytes.len() as u64,
        )
    }

    fn coff_object() -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
        bytes[20..25].copy_from_slice(b".data");
        bytes[36..40].copy_from_slice(&4u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
        bytes
    }

    fn add_member(ar: &mut Vec<u8>, name: &str, data: &[u8]) {
        let header = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}{}\n",
            0,
            0,
            0,
            0,
            data.len(),
            char::from(0x60)
        );
        ar.extend_from_slice(header.as_bytes());
        ar.extend_from_slice(data);
        if !data.len().is_multiple_of(2) {
            ar.push(b'\n');
        }
    }

    #[test]
    fn build_artifacts_require_a_valid_header_and_members() {
        let coff = coff_object();
        assert_eq!(classify(&coff), Some(Coff));
        let mut truncated = coff;
        truncated[40..44].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(classify(&truncated), None);

        let mut ar = b"!<arch>\n".to_vec();
        add_member(&mut ar, "first.obj/", &coff);
        assert_eq!(classify(&ar), Some(StaticLibrary));
        add_member(&mut ar, "lib.rmeta/", b"rust\0\0\0\x0Avalid test data");
        assert_eq!(classify(&ar), Some(RustLibrary));
        add_member(&mut ar, "unrelated.dat/", b"ordinary file contents");
        assert_eq!(classify(&ar), Some(Archive));
    }

    #[test]
    fn checks_text_and_cache_structure_before_classifying_noise() {
        assert_eq!(classify(b"{\"a\":1}"), Some(Json));
        assert_eq!(classify(b"{unbalanced"), None);
        assert_eq!(
            classify(b"2026-01-01 10:00 First\n2026-01-01 10:01 Second"),
            Some(Log)
        );
        assert_eq!(classify(b"#!/bin/sh\nexit 0\n"), Some(Script));
        let mut index = vec![0; 368 + 1024 * 4];
        index[..4].copy_from_slice(&0xC103_CAC3u32.to_le_bytes());
        index[4..8].copy_from_slice(&0x0003_0000u32.to_le_bytes());
        index[28..32].copy_from_slice(&1024u32.to_le_bytes());
        assert_eq!(classify(&index), Some(ChromiumIndex));
        index.pop();
        assert_eq!(classify(&index), None);
    }

    #[test]
    fn zip_subtypes_are_based_on_members() {
        let mut bytes = vec![0; 30];
        bytes[..4].copy_from_slice(b"PK\x03\x04");
        let directory_start = bytes.len() as u32;
        for name in [b"[Content_Types].xml".as_slice(), b"word/document.xml"] {
            let mut entry = [0; 46];
            entry[..4].copy_from_slice(b"PK\x01\x02");
            entry[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            bytes.extend(entry);
            bytes.extend(name);
        }
        let directory_size = bytes.len() as u32 - directory_start;
        let mut end = [0; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[8..10].copy_from_slice(&2u16.to_le_bytes());
        end[10..12].copy_from_slice(&2u16.to_le_bytes());
        end[12..16].copy_from_slice(&directory_size.to_le_bytes());
        end[16..20].copy_from_slice(&directory_start.to_le_bytes());
        bytes.extend(end);
        assert_eq!(
            zip_subtype(&mut Cursor::new(&bytes), bytes.len() as u64),
            Some(WordZip)
        );
        bytes.truncate(bytes.len() - 3);
        assert_eq!(
            zip_subtype(&mut Cursor::new(&bytes), bytes.len() as u64),
            None
        );
    }
}
