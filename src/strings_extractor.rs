use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_STRINGS_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MIN_STRING_LEN: usize = 4;
const MAX_STRING_LEN: usize = 2048;
const MAX_STRINGS_PER_ENCODING: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringsPreset {
    All,
    MemoryInjection,
    MinecraftClicker,
    NetworkUrls,
    PdbPaths,
    Packing,
}

impl StringsPreset {
    pub fn label(&self) -> &'static str {
        match self {
            StringsPreset::All => "All",
            StringsPreset::MemoryInjection => "Injection / Memory",
            StringsPreset::MinecraftClicker => "Minecraft / Cheat",
            StringsPreset::NetworkUrls => "URLs / Discord",
            StringsPreset::PdbPaths => "PDB / Paths",
            StringsPreset::Packing => "Packing",
        }
    }

    pub fn matches(&self, text_lower: &str) -> bool {
        match self {
            StringsPreset::All => true,
            StringsPreset::MemoryInjection => {
                const KEYWORDS: &[&str] = &[
                    "writeprocessmemory",
                    "readprocessmemory",
                    "virtualallocex",
                    "virtualprotect",
                    "createremotethread",
                    "ntwritevirtualmemory",
                    "ntallocatevirtualmemory",
                    "zwmapviewofsection",
                    "queueuserapc",
                    "setwindowshookex",
                    "mouse_event",
                    "sendinput",
                    "getasynckeystate",
                    "loadlibrary",
                    "manualmap",
                    "inject",
                ];
                KEYWORDS.iter().any(|k| text_lower.contains(k))
            }
            StringsPreset::MinecraftClicker => {
                const KEYWORDS: &[&str] = &[
                    "minecraft",
                    "javaw",
                    "jvm.dll",
                    "net/minecraft",
                    "net.minecraft",
                    "clicker",
                    "autoclick",
                    "jitter",
                    "butterfly",
                    "reach",
                    "velocity",
                    "killaura",
                    "aimassist",
                    "slinky",
                    "vape",
                    "doomsday",
                    "exodus",
                    "breeze",
                    "drip",
                    "entropy",
                    "karma",
                ];
                KEYWORDS.iter().any(|k| text_lower.contains(k))
            }
            StringsPreset::NetworkUrls => {
                text_lower.contains("http://")
                    || text_lower.contains("https://")
                    || text_lower.contains("discord.gg")
                    || text_lower.contains("discordapp")
                    || text_lower.contains("t.me/")
                    || text_lower.contains("ws://")
                    || text_lower.contains("wss://")
            }
            StringsPreset::PdbPaths => {
                text_lower.contains(".pdb")
                    || text_lower.contains(":\\users\\")
                    || text_lower.contains("\\release\\")
                    || text_lower.contains("\\debug\\")
            }
            StringsPreset::Packing => {
                const MARKERS: &[&str] = &[
                    "upx!",
                    "upx0",
                    "upx1",
                    "upx2",
                    "vmprotect",
                    ".vmp0",
                    ".vmp1",
                    ".vmp2",
                    ".vmp3",
                    "themida",
                    "winlice",
                    ".oreans",
                    "virtualizer",
                    ".vlizer",
                    "enigma protector",
                    ".enigma1",
                    ".enigma2",
                    ".aspack",
                    ".mpress1",
                    ".mpress2",
                    ".nsp0",
                    ".nsp1",
                    ".pec1",
                    ".pec2",
                    ".petite",
                    ".obsidiu",
                    "confuserex",
                    "confuser.core",
                    ".netreactor",
                    "_meipass",
                    "pyinstaller_",
                    "pyi-runtime-tmpdir",
                    "pyi-python-flag",
                ];
                MARKERS.iter().any(|marker| text_lower.contains(marker))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractedString {
    pub offset: usize,
    pub is_wide: bool,
    pub text: String,
    pub text_lower: String,
}

#[derive(Debug, Clone)]
pub struct FileStringsReport {
    pub target_path: String,
    pub strings: Vec<ExtractedString>,
    pub elapsed_ms: u128,
    pub error: Option<String>,
    pub limited: bool,
}

pub fn extract_file_strings(path: &str, cancel: &AtomicBool) -> FileStringsReport {
    let started = std::time::Instant::now();
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return FileStringsReport {
                target_path: path.to_string(),
                strings: Vec::new(),
                elapsed_ms: 0,
                error: Some(format!("Cannot open file: {e}")),
                limited: false,
            };
        }
    };

    let mut data = Vec::new();
    let read = (|| {
        let mut reader = file.take((MAX_STRINGS_SCAN_BYTES + 1) as u64);
        let mut chunk = [0; 64 * 1024];
        while !cancel.load(Ordering::Relaxed) {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(len) => data.extend_from_slice(&chunk[..len]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })();
    if let Err(e) = read {
        return FileStringsReport {
            target_path: path.to_string(),
            strings: Vec::new(),
            elapsed_ms: started.elapsed().as_millis(),
            error: Some(format!("Read error: {e}")),
            limited: false,
        };
    }

    let bytes_limited = data.len() > MAX_STRINGS_SCAN_BYTES;
    data.truncate(MAX_STRINGS_SCAN_BYTES);
    let (mut out, strings_limited) = extract_strings_from_slice(&data, cancel);
    out.sort_unstable_by_key(|s| s.offset);

    FileStringsReport {
        target_path: path.to_string(),
        strings: out,
        elapsed_ms: started.elapsed().as_millis(),
        error: None,
        limited: bytes_limited || strings_limited,
    }
}

fn extract_strings_from_slice(data: &[u8], cancel: &AtomicBool) -> (Vec<ExtractedString>, bool) {
    let mut results = Vec::with_capacity(4096);
    let mut limited = false;

    let mut offset = 0;
    for (i, run) in data
        .split(|b| !(0x20..=0x7E).contains(b) && *b != b'\t')
        .enumerate()
    {
        if i % 4096 == 0 && cancel.load(Ordering::Relaxed) {
            return (Vec::new(), false);
        }
        let start = offset;
        offset += run.len() + 1;
        if run.len() < MIN_STRING_LEN {
            continue;
        }
        let ascii = std::str::from_utf8(run).expect("ASCII bytes");
        let trimmed = ascii.trim();
        if trimmed.len() < MIN_STRING_LEN {
            continue;
        }
        if results.len() == MAX_STRINGS_PER_ENCODING {
            limited = true;
            break;
        }
        limited |= trimmed.len() > MAX_STRING_LEN;
        let text = &trimmed[..trimmed.len().min(MAX_STRING_LEN)];
        results.push(ExtractedString {
            offset: start + (ascii.len() - ascii.trim_start().len()),
            is_wide: false,
            text: text.to_string(),
            text_lower: text.to_ascii_lowercase(),
        });
    }

    for align in [0usize, 1usize] {
        let limit = results.len() + MAX_STRINGS_PER_ENCODING / 2;
        let mut chars = Vec::new();
        let mut run_offset = align;
        let words = data
            .get(align..)
            .unwrap_or_default()
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        for (i, code) in words.chain(std::iter::once(0)).enumerate() {
            if i % 4096 == 0 && cancel.load(Ordering::Relaxed) {
                return (Vec::new(), false);
            }
            let offset = align + i * 2;
            if (0x0020..=0x007E).contains(&code) || (0x0400..=0x04FF).contains(&code) {
                if chars.is_empty() {
                    if code == 0x20 {
                        continue;
                    }
                    run_offset = offset;
                }
                if chars.len() < MAX_STRING_LEN {
                    chars.push(code);
                } else {
                    limited = true;
                }
                continue;
            }
            if chars.len() >= MIN_STRING_LEN {
                let mut text = String::from_utf16_lossy(&chars);
                text.truncate(text.trim_end().len());
                if text.chars().count() < MIN_STRING_LEN {
                    chars.clear();
                    continue;
                }
                if results.len() == limit {
                    limited = true;
                    break;
                }
                results.push(ExtractedString {
                    offset: run_offset,
                    is_wide: true,
                    text_lower: text.to_lowercase(),
                    text,
                });
            }
            chars.clear();
        }
    }

    (results, limited)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ascii_and_wide_strings() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x00\x00WriteProcessMemory\x00\x00");
        for u in "Minecraft 1.8.9".encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(b"\x00\x00");

        let (extracted, limited) = extract_strings_from_slice(&buf, &AtomicBool::new(false));
        assert!(!limited);
        assert!(
            extracted
                .iter()
                .any(|s| !s.is_wide && s.text == "WriteProcessMemory")
        );
        assert!(
            extracted
                .iter()
                .any(|s| s.is_wide && s.text == "Minecraft 1.8.9")
        );
        assert!(StringsPreset::MemoryInjection.matches("writeprocessmemory"));
        assert!(StringsPreset::MinecraftClicker.matches("minecraft 1.8.9"));
        assert!(StringsPreset::Packing.matches("packed using upx!"));
        assert!(!StringsPreset::Packing.matches("ordinary high-entropy resource"));
    }

    #[test]
    fn strings_keep_trimmed_offsets_and_exact_length_wide_strings() {
        let (ascii, _) = extract_strings_from_slice(b"\0  ASCII ", &AtomicBool::new(false));
        assert!(
            ascii
                .iter()
                .any(|s| !s.is_wide && s.offset == 3 && s.text == "ASCII")
        );
        let (wide, _) = extract_strings_from_slice(b"\xffU\0P\0X\0!\0", &AtomicBool::new(false));
        assert!(
            wide.iter()
                .any(|s| s.is_wide && s.offset == 1 && s.text == "UPX!")
        );
    }
}
