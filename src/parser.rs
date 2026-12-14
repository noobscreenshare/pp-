use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_SEARCH_RESULTS_PATH: &str = r"C:\Search results.txt";

#[derive(Debug, Clone)]
pub struct ParsedPathItem {
    pub normalized: String,
    pub raw_as_written: Option<String>,
    pub occurrences: usize,
    pub unresolved_device_volume: bool,
}

pub fn detect_unicode_spoofing(path: &str) -> Option<String> {
    for ch in path.chars() {
        let cp = ch as u32;
        if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069) {
            return Some("Bidi RLO Override".to_string());
        }
        if matches!(cp, 0x200B..=0x200F | 0x2060 | 0xFEFF | 0x00AD) {
            return Some("Invisible Zero-Width Char".to_string());
        }
    }

    let (_, filename) = split_dir_and_name(path);
    if filename.contains("    ") {
        return Some("Multi-Space Padding".to_string());
    }

    for token in filename.split([' ', '_', '-', '.', '(', ')', '[', ']']) {
        if token.len() < 2 {
            continue;
        }
        let has_latin = token.chars().any(|c| c.is_ascii_alphabetic());
        let has_cyrillic = token
            .chars()
            .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
        if has_latin && has_cyrillic && token.chars().any(is_cyrillic_homoglyph) {
            return Some("Homoglyph Mixed Script".to_string());
        }
    }

    None
}

fn is_cyrillic_homoglyph(c: char) -> bool {
    matches!(
        c,
        'а' | 'е'
            | 'о'
            | 'р'
            | 'с'
            | 'у'
            | 'х'
            | 'і'
            | 'ѕ'
            | 'ј'
            | 'А'
            | 'В'
            | 'Е'
            | 'К'
            | 'М'
            | 'Н'
            | 'О'
            | 'Р'
            | 'С'
            | 'Т'
            | 'У'
            | 'Х'
            | 'І'
    )
}

const KNOWN_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".sys", ".jar", ".asi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py", ".pyd",
    ".scr", ".cpl", ".msi", ".ocx", ".drv", ".efi", ".pf", ".lnk", ".dmp", ".com", ".pif",
];

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn MultiByteToWideChar(
        codepage: u32,
        dwflags: u32,
        lpmultibytestr: *const u8,
        cbmultibyte: i32,
        lpwidecharstr: *mut u16,
        cchwidechar: i32,
    ) -> i32;
}

pub struct PathNormalizer {
    device_map: HashMap<String, String>,
    volume_guid_map: HashMap<String, String>,
    env_map: HashMap<String, String>,
    system_root: String,
}

impl PathNormalizer {
    pub fn new() -> Self {
        let mut env_map = HashMap::new();
        for (k, v) in std::env::vars() {
            let val = v.trim_end_matches(['\\', '/']).to_string();
            if !val.is_empty() {
                env_map.insert(k.to_lowercase(), val);
            }
        }
        let system_root = env_map
            .get("systemroot")
            .or_else(|| env_map.get("windir"))
            .cloned()
            .unwrap_or_else(|| r"C:\Windows".to_string());

        Self {
            device_map: build_device_drive_map(),
            volume_guid_map: build_volume_guid_map(),
            env_map,
            system_root,
        }
    }
}

#[cfg(windows)]
fn build_device_drive_map() -> HashMap<String, String> {
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

    let mut map = HashMap::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let dos_name: Vec<u16> = format!("{letter}:\0").encode_utf16().collect();
        let mut buf = vec![0u16; 512];
        let len = unsafe { QueryDosDeviceW(dos_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(len as usize);
            let target = String::from_utf16_lossy(&buf[..end]);
            let mut key = target.to_ascii_lowercase();
            if !key.ends_with('\\') {
                key.push('\\');
            }
            map.insert(key, format!("{letter}:\\"));
        }
    }
    map
}

#[cfg(not(windows))]
fn build_device_drive_map() -> HashMap<String, String> {
    HashMap::new()
}

#[cfg(windows)]
fn build_volume_guid_map() -> HashMap<String, String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetLogicalDrives, GetVolumeNameForVolumeMountPointW,
    };

    let mut map = HashMap::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let mount: Vec<u16> = format!("{letter}:\\\0").encode_utf16().collect();
        let mut vol_buf = [0u16; 128];
        let ok = unsafe {
            GetVolumeNameForVolumeMountPointW(
                mount.as_ptr(),
                vol_buf.as_mut_ptr(),
                vol_buf.len() as u32,
            )
        };
        if ok != 0 {
            let end = vol_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(vol_buf.len());
            let vol_name = String::from_utf16_lossy(&vol_buf[..end]).to_ascii_lowercase();
            if let Some(idx) = vol_name.find("volume{") {
                let mut key = vol_name[idx..].to_string();
                if !key.ends_with('\\') {
                    key.push('\\');
                }
                map.insert(key, format!("{letter}:\\"));
            }
        }
    }
    map
}

#[cfg(not(windows))]
fn build_volume_guid_map() -> HashMap<String, String> {
    HashMap::new()
}

fn decode_text_bytes(bytes: &[u8]) -> Cow<'_, str> {
    if bytes.is_empty() {
        return Cow::Borrowed("");
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Cow::Owned(String::from_utf16_lossy(&u16s));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Cow::Owned(String::from_utf16_lossy(&u16s));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]);
    }

    let sample = &bytes[..bytes.len().min(4096)];
    let mut zeros = [0usize; 2];
    for pair in sample.chunks_exact(2) {
        zeros[0] += usize::from(pair[0] == 0);
        zeros[1] += usize::from(pair[1] == 0);
    }
    let le = zeros[1] > zeros[0];
    let dominant = zeros[usize::from(le)];
    if dominant >= 2 && dominant > 2 * zeros[usize::from(!le)] {
        let marker = if le { b":\0\\\0" } else { b"\0:\0\\" };
        let slash = if le { b":\0/\0" } else { b"\0:\0/" };
        if dominant * 4 >= sample.len()
            || sample
                .windows(4)
                .step_by(2)
                .any(|w| w == marker || w == slash)
        {
            let words = bytes
                .chunks_exact(2)
                .map(|p| {
                    if le {
                        u16::from_le_bytes([p[0], p[1]])
                    } else {
                        u16::from_be_bytes([p[0], p[1]])
                    }
                })
                .collect::<Vec<_>>();
            return Cow::Owned(String::from_utf16_lossy(&words));
        }
    }

    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(utf8);
    }

    #[cfg(windows)]
    unsafe {
        const CP_ACP: u32 = 0;
        if bytes.len() <= i32::MAX as usize {
            let needed = MultiByteToWideChar(
                CP_ACP,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    CP_ACP,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    return Cow::Owned(String::from_utf16_lossy(&wide[..written as usize]));
                }
            }
        }
    }

    String::from_utf8_lossy(bytes)
}

fn percent_decode(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn line_might_contain_path(line: &str) -> bool {
    let b = line.as_bytes();
    if b.len() < 3 {
        return false;
    }
    b.contains(&b'\\')
        || b.contains(&b'%')
        || (b.contains(&b'/') && b.windows(2).any(|w| w == b":/"))
}

#[inline]
fn contains_ascii_nocase(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let limit = haystack.len().checked_sub(needle.len())?;
    (0..=limit).find(|&i| {
        haystack[i].eq_ignore_ascii_case(&first)
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
    })
}

#[inline]
fn next_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn expand_special_prefixes_cow<'a>(
    line: &'a str,
    norm: &PathNormalizer,
) -> std::borrow::Cow<'a, str> {
    let trimmed = line.trim_matches(|c: char| c == '\r' || c == '\n' || c == '\0');
    let b = trimmed.as_bytes();
    if b.len() < 4 {
        return std::borrow::Cow::Borrowed(trimmed);
    }

    let has_device = contains_ascii_nocase(b, b"\\device\\").is_some();
    let has_vol = contains_ascii_nocase(b, b"volume{").is_some();
    let has_sysroot = contains_ascii_nocase(b, b"systemroot\\").is_some();
    let has_env = b.contains(&b'%');

    if !has_device && !has_vol && !has_sysroot && !has_env {
        return std::borrow::Cow::Borrowed(trimmed);
    }

    let mut output = String::new();
    let mut cursor = 0;
    for (i, ch) in trimmed.char_indices() {
        if i < cursor || !matches!(ch, '\\' | 'V' | 'v' | 'S' | 's' | '%') {
            continue;
        }
        let tail = &trimmed[i..];
        let before = &b[..i];
        let boundary = before.last().is_none_or(|c| {
            c.is_ascii_whitespace()
                || matches!(
                    c,
                    b'"' | b'\'' | b'=' | b';' | b',' | b'(' | b'[' | b'|' | b'@'
                )
        });
        let prefixed = before.ends_with(br"\\?\") || before.ends_with(br"\??\");
        let starts = |prefix: &str| {
            tail.get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        };
        let mut start = i;
        let mut trailing_slash = false;
        let replacement = if has_device && (boundary || prefixed) && starts(r"\device\") {
            norm.device_map
                .iter()
                .find(|(k, _)| starts(k))
                .map(|(k, v)| (k.len(), v))
        } else if has_vol && (boundary || prefixed) && starts("volume{") {
            if prefixed {
                start = i - 4;
            }
            norm.volume_guid_map
                .iter()
                .find(|(k, _)| starts(k))
                .map(|(k, v)| (k.len(), v))
        } else if has_sysroot && boundary && (starts(r"\systemroot\") || starts(r"systemroot\")) {
            trailing_slash = true;
            Some((
                if ch == '\\' {
                    r"\systemroot\".len()
                } else {
                    r"systemroot\".len()
                },
                &norm.system_root,
            ))
        } else if ch == '%' && boundary {
            tail[1..].find('%').and_then(|n| {
                let key = tail[1..1 + n].to_lowercase();
                let value = norm.env_map.get(&key)?;
                let vb = value.as_bytes();
                if vb.get(1) != Some(&b':') || value.contains(';') {
                    return None;
                }
                Some((n + 2, value))
            })
        } else {
            None
        };
        if let Some((consumed, value)) = replacement
            && start >= cursor
        {
            output.push_str(&trimmed[cursor..start]);
            output.push_str(value);
            if trailing_slash {
                output.push('\\');
            }
            cursor = i + consumed;
        }
    }
    if cursor == 0 {
        return std::borrow::Cow::Borrowed(trimmed);
    }
    output.push_str(&trimmed[cursor..]);
    std::borrow::Cow::Owned(output)
}

pub fn extract_paths_from_line(line: &str, norm: &PathNormalizer) -> Vec<String> {
    if !line_might_contain_path(line) {
        return Vec::new();
    }

    extract_candidate_line(line, norm)
}

fn extract_candidate_line(line: &str, norm: &PathNormalizer) -> Vec<String> {
    let mut results = Vec::new();
    let expanded = expand_special_prefixes_cow(line, norm);
    let s: &str = expanded.as_ref();
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return results;
    }

    let mut i = 1usize;

    while i + 1 < bytes.len() {
        if bytes[i] != b':' {
            i += 1;
            continue;
        }
        let is_backslash = bytes[i + 1] == b'\\';
        let is_fwslash = bytes[i + 1] == b'/';
        if is_backslash || is_fwslash {
            let drive_byte = bytes[i - 1];
            if drive_byte.is_ascii_alphabetic() {
                let drive_start = i - 1;

                let mut skip = false;
                if is_fwslash && drive_start > 0 && bytes[drive_start - 1].is_ascii_alphanumeric() {
                    skip = true;
                }

                if !skip {
                    let uri_start = ["file://localhost/", "file:///", "file:/", "file:"]
                        .iter()
                        .find_map(|prefix| {
                            let start = drive_start.checked_sub(prefix.len())?;
                            bytes[start..drive_start]
                                .eq_ignore_ascii_case(prefix.as_bytes())
                                .then_some(start)
                        });
                    let path_start = uri_start.unwrap_or(drive_start);
                    let raw_tail = &s[drive_start..];
                    let candidate_quote = if path_start > 0
                        && (bytes[path_start - 1] == b'"' || bytes[path_start - 1] == b'\'')
                    {
                        Some(bytes[path_start - 1] as char)
                    } else if drive_start >= 5
                        && (&bytes[drive_start - 4..drive_start] == br"\??\"
                            || &bytes[drive_start - 4..drive_start] == br"\\?\")
                        && (bytes[drive_start - 5] == b'"' || bytes[drive_start - 5] == b'\'')
                    {
                        Some(bytes[drive_start - 5] as char)
                    } else {
                        None
                    };
                    let quote_char = candidate_quote.filter(|&q| raw_tail.contains(q));

                    let (candidate, consumed_len) =
                        slice_single_path(raw_tail, quote_char, uri_start.is_some());

                    let candidate = if uri_start.is_some() {
                        candidate.split(['?', '#']).next().unwrap_or(candidate)
                    } else {
                        candidate
                    };
                    let decoded;
                    let candidate = if uri_start.is_some() && candidate.as_bytes().contains(&b'%') {
                        decoded = percent_decode(candidate);
                        decoded.as_str()
                    } else {
                        candidate
                    };
                    if let Some(clean) = finalize_and_canonicalize_path(
                        candidate,
                        quote_char.is_some(),
                        uri_start.is_some(),
                    ) {
                        results.push(clean);
                    }

                    i = next_char_boundary(s, drive_start + consumed_len.max(3));
                    continue;
                }
            }
        }
        i += 1;
    }

    results
}

fn starts_drive(bytes: &[u8]) -> bool {
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn slice_single_path(tail: &str, quote_char: Option<char>, file_uri: bool) -> (&str, usize) {
    let quote_end = quote_char.and_then(|quote| tail.find(quote));
    if let Some(end_q) = quote_end {
        for (k, _) in tail[..end_q].match_indices(';') {
            if k >= 3 && starts_drive(tail[k + 1..end_q].trim_start().as_bytes()) {
                return (&tail[..k], k + 1);
            }
        }
        return (&tail[..end_q], end_q + 1);
    }

    let mut hard_end = tail.len();
    for (idx, ch) in tail.char_indices() {
        if idx >= 3 && (matches!(ch, '"' | '<' | '>' | '|' | '*' | '?' | ';') || ch.is_control()) {
            hard_end = idx;
            break;
        }
    }
    let slice = &tail[..hard_end];

    let mut effective_end = slice.len();
    let sbytes = slice.as_bytes();
    let mut j = 4usize;
    while j + 2 < sbytes.len() {
        if sbytes[j + 1] == b':'
            && (sbytes[j + 2] == b'\\' || sbytes[j + 2] == b'/')
            && sbytes[j].is_ascii_alphabetic()
            && matches!(sbytes[j - 1], b' ' | b'=' | b'\\' | b',')
        {
            let cut = if j >= 4 && (&sbytes[j - 4..j] == br"\??\" || &sbytes[j - 4..j] == br"\\?\")
            {
                j - 4
            } else {
                slice[..j].trim_end_matches([' ', ',', '=']).len()
            };
            if slice.is_char_boundary(cut) {
                effective_end = cut;
                break;
            }
        }
        j += 1;
    }
    let slice = &slice[..effective_end];

    let sbytes = slice.as_bytes();
    if !file_uri && contains_any_delimiter_after_dot(sbytes) {
        for &ext in KNOWN_EXTENSIONS {
            let ebytes = ext.as_bytes();
            let mut pos = 3usize;
            while let Some(rel) = contains_ascii_nocase(&sbytes[pos..], ebytes) {
                let ext_end = pos + rel + ebytes.len();
                if ext_end >= sbytes.len() {
                    return (slice, slice.len());
                }
                let next_b = sbytes[ext_end];
                if matches!(next_b, b',' | b':' | b')' | b']')
                    && !sbytes[ext_end + 1..].contains(&b'\\')
                {
                    return (&slice[..ext_end], ext_end);
                }
                if next_b == b' ' {
                    let rest = slice[ext_end..].trim_start();
                    if rest.starts_with('-') || rest.starts_with('/') || rest.starts_with('"') {
                        return (&slice[..ext_end], ext_end);
                    }
                }
                pos = ext_end;
            }
        }
    }

    (slice, slice.len())
}

#[inline]
fn contains_any_delimiter_after_dot(bytes: &[u8]) -> bool {
    let mut seen_dot = false;
    for &b in bytes.iter().skip(3) {
        if b == b'.' {
            seen_dot = true;
        } else if seen_dot && matches!(b, b' ' | b',' | b':' | b')' | b']') {
            return true;
        }
    }
    false
}

fn finalize_and_canonicalize_path(raw: &str, quoted: bool, file_uri: bool) -> Option<String> {
    let trimmed = raw.trim_end_matches([' ', '\t', '\0']);
    if trimmed.len() < 3 {
        return None;
    }

    let mut s = if trimmed.contains('/') {
        trimmed.replace('/', "\\")
    } else {
        trimmed.to_string()
    };

    if s.len() > 3 {
        if let Some(rel_colon) = s[2..].find(':') {
            s.truncate(2 + rel_colon);
        }
    }

    if !quoted
        && !file_uri
        && let Some(comma_pos) = s.rfind(',')
    {
        let suffix = &s[comma_pos + 1..];
        if suffix.parse::<i32>().is_ok() {
            s.truncate(comma_pos);
        }
    }

    let s = s.trim_end_matches([' ', '\t']);
    if s.len() < 3 {
        return None;
    }

    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }

    if s[3..]
        .chars()
        .any(|c| matches!(c, '<' | '>' | '|' | '?' | '*' | '"') || c.is_control())
    {
        return None;
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let mut parts: Vec<&str> = Vec::new();
    for (idx, seg) in s[3..].split('\\').enumerate() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if file_uri && idx == 0 && is_bracketed_guid(seg) {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }

    if let Some(last) = parts.last_mut() {
        *last = last.trim_end_matches([' ', '.']);
    }
    if parts.last().is_some_and(|last| last.is_empty())
        || parts.iter().any(|segment| segment.contains('\u{FFFD}'))
    {
        return None;
    }

    Some(format!("{drive}:\\{}", parts.join("\\")))
}

fn is_bracketed_guid(seg: &str) -> bool {
    let b = seg.as_bytes();
    b.len() == 38
        && b[0] == b'['
        && b[37] == b']'
        && b[1..37].iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

#[cfg(windows)]
pub fn resolve_real_windows_casing(path: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

    if let Ok(canon) = fs::canonicalize(path) {
        let s = canon.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if stripped.len() >= 4 && stripped.as_bytes()[1] == b':' {
                return Some(stripped.to_string());
            }
        }
    }

    if path.contains('~') {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut out = vec![0u16; 1024];
        let len = unsafe { GetLongPathNameW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
        if len > 0 && (len as usize) < out.len() {
            return Some(String::from_utf16_lossy(&out[..len as usize]));
        }
    }

    None
}

#[cfg(not(windows))]
pub fn resolve_real_windows_casing(_path: &str) -> Option<String> {
    None
}

pub fn split_dir_and_name(path: &str) -> (&str, &str) {
    match path.rfind('\\') {
        Some(pos) => (&path[..=pos], &path[pos + 1..]),
        None => ("", path),
    }
}

fn split_on_newlines(content: &[u8], num_chunks: usize) -> Vec<std::ops::Range<usize>> {
    if content.len() < 64 * 1024 || num_chunks <= 1 {
        return std::iter::once(0..content.len()).collect();
    }
    let step = (content.len() / num_chunks).max(16 * 1024);
    let bytes = content;
    let mut slices = Vec::with_capacity(num_chunks + 1);
    let mut start = 0usize;

    while start < bytes.len() {
        let target = (start + step).min(bytes.len());
        if target >= bytes.len() {
            slices.push(start..content.len());
            break;
        }
        let end = match bytes[target..].iter().position(|&b| b == b'\n') {
            Some(rel) => target + rel + 1,
            None => bytes.len(),
        };
        slices.push(start..end);
        start = end;
    }

    slices
}

pub fn parse_path_items_from_file(
    file_path: &Path,
    cancel: &AtomicBool,
) -> Result<Vec<ParsedPathItem>, String> {
    let bytes = fs::read(file_path)
        .map_err(|e| format!("Failed to read '{}': {}", file_path.display(), e))?;
    if cancel.load(Ordering::Relaxed) {
        return Ok(Vec::new());
    }
    if let Some(utf8) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(parse_utf8_items(utf8, None, cancel));
    }
    Ok(match decode_text_bytes(&bytes) {
        Cow::Borrowed(text) => parse_path_items(text, cancel),
        Cow::Owned(text) => {
            drop(bytes);
            parse_path_items(&text, cancel)
        }
    })
}

fn extract_unmounted_device_path(
    tail: &str,
    quote: Option<char>,
    norm: &PathNormalizer,
) -> Option<String> {
    for dev_prefix in norm.device_map.keys() {
        if tail
            .get(..dev_prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(dev_prefix))
        {
            return None;
        }
    }
    let (sliced, _) = slice_single_path(tail, quote, false);
    let prefix_len = "\\Device\\HarddiskVolume".len();
    let rest = sliced.get(prefix_len..)?;
    let slash = rest.find(['\\', '/'])?;
    if slash == 0 || !rest[..slash].bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let alias = &sliced[..prefix_len + slash];
    let drive_path = format!("C:{}", &rest[slash..]);
    let normalized = finalize_and_canonicalize_path(&drive_path, quote.is_some(), false)?;
    (normalized.len() > 3).then(|| format!("{alias}{}", &normalized[2..]))
}

fn parse_path_items(content: &str, cancel: &AtomicBool) -> Vec<ParsedPathItem> {
    parse_utf8_items(content.as_bytes(), Some(content), cancel)
}

fn parse_utf8_items(
    content: &[u8],
    valid: Option<&str>,
    cancel: &AtomicBool,
) -> Vec<ParsedPathItem> {
    let norm = PathNormalizer::new();
    let threads = rayon::current_num_threads().max(2) * 2;
    let chunks = split_on_newlines(content, threads);

    let per_chunk: Vec<Vec<ParsedPathItem>> = chunks
        .par_iter()
        .map(|range| {
            let chunk = if let Some(text) = valid {
                Cow::Borrowed(&text[range.clone()])
            } else {
                String::from_utf8_lossy(&content[range.clone()])
            };
            let mut local: Vec<ParsedPathItem> = Vec::new();
            let mut seen = HashMap::<&str, std::ops::Range<usize>>::new();
            for (i, line) in chunk.lines().enumerate() {
                if i % 1024 == 0 && cancel.load(Ordering::Relaxed) {
                    break;
                }
                if !line_might_contain_path(line) {
                    continue;
                }
                if let Some(range) = seen.get(line) {
                    for item in &mut local[range.clone()] {
                        item.occurrences += 1;
                    }
                    continue;
                }
                let start = local.len();
                let mut push = |normalized, raw_as_written, unresolved_device_volume| {
                    local.push(ParsedPathItem {
                        normalized,
                        raw_as_written,
                        occurrences: 1,
                        unresolved_device_volume,
                    });
                };
                let extracted = extract_candidate_line(line, &norm);
                if !extracted.is_empty() {
                    let raw_trim = line.trim();
                    for p in extracted {
                        let raw_opt = if !raw_trim.eq_ignore_ascii_case(&p) && raw_trim.len() <= 320
                        {
                            Some(raw_trim.to_string())
                        } else {
                            None
                        };
                        push(p, raw_opt, false);
                    }
                }
                let mut volume_tail = line;
                while let Some(index) = contains_ascii_nocase(volume_tail.as_bytes(), b"volume{") {
                    let before = &volume_tail.as_bytes()[..index];
                    let tail = &volume_tail[index..];
                    if (before.ends_with(br"\\?\") || before.ends_with(br"\??\"))
                        && let Some(prefix) = tail.get(..45)
                        && prefix.ends_with(r"}\")
                        && prefix.is_ascii()
                        && is_bracketed_guid(&format!("[{}]", &prefix[7..43]))
                        && !norm
                            .volume_guid_map
                            .contains_key(&prefix.to_ascii_lowercase())
                    {
                        let quote = before
                            .len()
                            .checked_sub(5)
                            .and_then(|i| before.get(i))
                            .filter(|&&b| matches!(b, b'"' | b'\''))
                            .map(|&b| b as char);
                        let dos = format!("C:{}", &tail[44..]);
                        let (item, _) = slice_single_path(&dos, quote, false);
                        if let Some(path) =
                            finalize_and_canonicalize_path(item, quote.is_some(), false)
                        {
                            push(format!(r"\\?\{}{}", prefix, &path[3..]), None, true);
                        }
                    }
                    volume_tail = &tail[7..];
                }
                let mut device_tail = line;
                let prefix = b"\\device\\harddiskvolume";
                while let Some(index) = contains_ascii_nocase(device_tail.as_bytes(), prefix) {
                    let preceding = &device_tail.as_bytes()[..index];
                    let root_boundary = preceding.last().is_none_or(|&byte| {
                        byte.is_ascii_whitespace()
                            || matches!(byte, b'"' | b'\'' | b';' | b'=' | b'(' | b'[' | b':')
                    }) && !(preceding.len() >= 2
                        && preceding.ends_with(b":")
                        && preceding[preceding.len() - 2].is_ascii_alphabetic())
                        || preceding.ends_with(br"\??\")
                        || preceding.ends_with(br"\\?\");
                    let quote = preceding
                        .last()
                        .and_then(|&byte| matches!(byte, b'"' | b'\'').then_some(byte as char));
                    if root_boundary
                        && let Some(unmounted) =
                            extract_unmounted_device_path(&device_tail[index..], quote, &norm)
                    {
                        let raw = line.trim();
                        let raw_opt = (raw.len() <= 320).then(|| raw.to_string());
                        push(unmounted, raw_opt, true);
                    }
                    device_tail = &device_tail[index + prefix.len()..];
                }
                if start < local.len() && seen.len() < 4096 {
                    seen.insert(line, start..local.len());
                }
            }
            local
        })
        .collect();

    let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(4096);
    let mut items: Vec<ParsedPathItem> = Vec::with_capacity(4096);

    for vec in per_chunk {
        if cancel.load(Ordering::Relaxed) {
            return Vec::new();
        }
        for item in vec {
            match index_by_key.entry(item.normalized.to_lowercase()) {
                std::collections::hash_map::Entry::Occupied(slot) => {
                    let entry = &mut items[*slot.get()];
                    entry.occurrences += item.occurrences;
                    if entry.raw_as_written.is_none() {
                        entry.raw_as_written = item.raw_as_written;
                    }
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(items.len());
                    items.push(item);
                }
            }
        }
    }

    items
}

#[cfg(test)]
fn parse_path_items_from_str(content: &str) -> Vec<ParsedPathItem> {
    parse_path_items(content, &AtomicBool::new(false))
}

#[cfg(test)]
pub fn parse_paths_from_file(file_path: &Path) -> Result<Vec<String>, String> {
    Ok(
        parse_path_items_from_file(file_path, &AtomicBool::new(false))?
            .into_iter()
            .map(|i| i.normalized)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_multiroot_lines_keep_order_counts_and_original_text() {
        let row = r#""C:\one.txt" "D:\two.log" "c:\One.txt""#;
        let dump = format!("{row}\n").repeat(5000);
        let items = parse_path_items_from_str(&dump);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].normalized, r"C:\one.txt");
        assert_eq!(items[0].occurrences, 10000);
        assert_eq!(items[1].occurrences, 5000);
        assert_eq!(items[1].raw_as_written.as_deref(), Some(row));
        assert!(matches!(
            decode_text_bytes(dump.as_bytes()),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn multiple_roots_in_one_line_and_literal_components() {
        let mut norm = PathNormalizer::new();
        norm.device_map
            .insert(r"\device\harddiskvolume818\".into(), r"D:\".into());
        norm.env_map.insert("fixture".into(), r"C:\Папка".into());
        norm.system_root = r"C:\Windows".into();
        norm.env_map
            .insert("systemroot".into(), norm.system_root.clone());
        assert_eq!(
            extract_paths_from_line(r"@%SystemRoot%\System32\SettingSyncCore.dll,-1024", &norm),
            [r"C:\Windows\System32\SettingSyncCore.dll"]
        );
        assert_eq!(
            extract_paths_from_line(
                r#"\Device\HarddiskVolume818\a;\Device\HarddiskVolume818\b;%FIXTURE%\1;%fixture%\2;\SystemRoot\x;\SystemRoot\y"#,
                &norm
            ),
            [
                r"D:\a",
                r"D:\b",
                r"C:\Папка\1",
                r"C:\Папка\2",
                r"C:\Windows\x",
                r"C:\Windows\y"
            ]
        );
        assert_eq!(
            extract_paths_from_line(r#"C:\Device\HarddiskVolume818\test.txt"#, &norm),
            [r"C:\Device\HarddiskVolume818\test.txt"]
        );
        assert_eq!(
            extract_paths_from_line(r#""C:\a.jar; D:\b.jar""#, &norm),
            [r"C:\a.jar", r"D:\b.jar"]
        );
        assert_eq!(
            extract_paths_from_line(r#"C:\a.txt,D:\b.log"#, &norm),
            [r"C:\a.txt", r"D:\b.log"]
        );
        assert_eq!(
            extract_paths_from_line(r#"file:///C:/test%23one.txt#position"#, &norm),
            [r"C:\test#one.txt"]
        );
    }

    #[test]
    fn offline_guid_and_bomless_non_ascii_paths_survive() {
        let raw = r"\\?\Volume{12345678-2222-3333-4444-123456789abc}\папка\пример.dll";
        let items = parse_path_items_from_str(raw);
        assert_eq!(items.len(), 1);
        assert!(items[0].unresolved_device_volume);
        assert_eq!(items[0].normalized, raw);
        let text = r"C:\Необычное имя папки\Программа.данные";
        for bytes in [
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
            text.encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect::<Vec<_>>(),
        ] {
            assert_eq!(decode_text_bytes(&bytes), text);
        }
    }

    #[test]
    fn normalizes_literals_and_file_uris_without_losing_components() {
        let norm = PathNormalizer::new();
        let guid = "[951acb36-4532-406f-b01d-770135d2a9da]";
        for (input, expected) in [
            (
                format!("file:C:/{guid}/Folder/cortex1.pdf"),
                r"C:\Folder\cortex1.pdf".to_string(),
            ),
            (
                format!(r#""C:\{guid}\Folder\cortex1.pdf""#),
                format!(r"C:\{guid}\Folder\cortex1.pdf"),
            ),
            (
                r#""file:///C:/Users/Test/my%3Bfile.exe,1""#.into(),
                r"C:\Users\Test\my;file.exe,1".into(),
            ),
            (r#""C:\Temp\app.exe,1""#.into(), r"C:\Temp\app.exe,1".into()),
            (
                r"C:\Test\app.dll, backup\legacy.zip".into(),
                r"C:\Test\app.dll, backup\legacy.zip".into(),
            ),
            (r"C:\Temp\Folder\..".into(), r"C:\Temp".into()),
            (r"C:\Temp\..".into(), r"C:\".into()),
            (
                r"C:\Temp\テスト📁.exe".into(),
                r"C:\Temp\テスト📁.exe".into(),
            ),
        ] {
            assert_eq!(
                extract_paths_from_line(&input, &norm),
                [expected],
                "{input}"
            );
        }
        assert_eq!(
            extract_paths_from_line(
                r#""C:\Temp\one.exe" "C:\Temp\two.exe;D:\Temp\three.exe""#,
                &norm
            ),
            [r"C:\Temp\one.exe", r"C:\Temp\two.exe", r"D:\Temp\three.exe"],
        );
        let mixed = parse_path_items_from_str(
            r"C:\Temp\one.exe; \Device\HarddiskVolume9876\folder\two.dll",
        );
        assert_eq!(mixed.len(), 2);
        assert!(
            mixed.iter().any(|entry| entry.unresolved_device_volume
                && entry.normalized.ends_with(r"folder\two.dll"))
        );
    }

    #[test]
    fn cache_paths_are_extracted_regardless_of_filename_suffix() {
        let paths = [
            r"C:\Cache_Data\index",
            r"C:\Cache_Data\缓存",
            r"C:\Cache_Data\.cache",
            r"C:\Cache_Data\tmp.forty_characters_do_not_make_a_name_invalid",
            r"C:\Cache\Device\HarddiskVolume9876\index",
            r"\Device\HarddiskVolume9876\Cache_Data\index",
            r"\Device\HarddiskVolume9876\Cache_Data\缓存",
        ];
        let parsed = parse_path_items_from_str(&paths.join("\n"));
        assert_eq!(parsed.len(), paths.len());
        for path in paths {
            assert!(
                parsed.iter().any(|entry| {
                    entry.normalized == path
                        && entry.unresolved_device_volume == path.starts_with(r"\Device\")
                }),
                "{path} missing or misclassified"
            );
        }
    }

    #[test]
    fn test_unicode_spoofing_and_unmounted_usb_detection() {
        assert_eq!(
            detect_unicode_spoofing("C:\\Windows\\System32\\sv\u{0441}host.exe"),
            Some("Homoglyph Mixed Script".to_string())
        );
        assert_eq!(
            detect_unicode_spoofing("C:\\Users\\Пк\\Desktop\\программа.exe"),
            None
        );
        assert_eq!(
            detect_unicode_spoofing("C:\\Temp\\cod\u{202E}txt.exe"),
            Some("Bidi RLO Override".to_string())
        );

        let items = parse_path_items_from_str(
            "\\Device\\HarddiskVolume99\\USB\\loader.exe\n\\Device\\HarddiskVolume99\\USB\\loader.exe",
        );
        assert_eq!(items.len(), 1);
        assert!(items[0].unresolved_device_volume);
        assert_eq!(items[0].occurrences, 2);
    }

    #[test]
    fn test_multibyte_utf8_garbage_never_panics() {
        let norm = PathNormalizer::new();
        let tricky_lines = [
            "0x7ffe002e (22): 虤C:\\WINDOWS\\System32\\cmd.exe",
            "0x1: 虤虤C:\\WINDOWS",
            "虤:\\not_a_drive\\虤",
            "ÿÿÿC:\\Users\\Пк\\Desktop\\тест.exe",
            "Ã²Xgl:\"C:\\Temp\\a.dll\"",
        ];
        for line in tricky_lines {
            let _ = extract_paths_from_line(line, &norm);
        }
        assert_eq!(
            extract_paths_from_line("0x1: 虤虤C:\\WINDOWS\\notepad.exe", &norm),
            vec![r"C:\WINDOWS\notepad.exe".to_string()]
        );
    }

    #[test]
    fn test_advanced_forensic_path_extraction() {
        let mut norm = PathNormalizer::new();
        norm.device_map
            .insert(r"\device\harddiskvolume3\".to_string(), r"C:\".to_string());
        norm.volume_guid_map.insert(
            r"volume{12345678-1234-1234-1234-123456789abc}\".to_string(),
            r"D:\".to_string(),
        );

        assert_eq!(
            extract_paths_from_line(
                r"0x1ffd7017eb0 (109): \??\c:\users\user\desktop\cheat.dll",
                &norm
            ),
            vec![r"C:\users\user\desktop\cheat.dll".to_string()]
        );

        assert_eq!(
            extract_paths_from_line(
                r#""C:\Temp\loader.exe" --silent -inject "D:\Mods\hook.dll",RunMain"#,
                &norm
            ),
            vec![
                r"C:\Temp\loader.exe".to_string(),
                r"D:\Mods\hook.dll".to_string()
            ]
        );

        assert_eq!(
            extract_paths_from_line(
                r"C:\Users\Test\Downloads\..\Desktop\clicker.exe:Zone.Identifier",
                &norm
            ),
            vec![r"C:\Users\Test\Desktop\clicker.exe".to_string()]
        );

        assert_eq!(
            extract_paths_from_line("file:///C:/Users/%D0%9F%D0%BA/Desktop/my%20tool.exe", &norm),
            vec![r"C:\Users\Пк\Desktop\my tool.exe".to_string()]
        );

        assert_eq!(
            extract_paths_from_line(r"\Device\HarddiskVolume3\Games\client.jar", &norm),
            vec![r"C:\Games\client.jar".to_string()]
        );

        assert_eq!(
            extract_paths_from_line(
                r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\Tools\app.exe,0",
                &norm
            ),
            vec![r"D:\Tools\app.exe".to_string()]
        );

        let cmd_extracted =
            extract_paths_from_line(r"c:\windows\system32\cmd.exe /c echo hi", &norm);
        assert_eq!(cmd_extracted.len(), 1);
        assert!(cmd_extracted[0].eq_ignore_ascii_case(r"C:\Windows\System32\cmd.exe"));

        assert_eq!(
            extract_paths_from_line(
                r#"javaw.exe -cp "C:\MC\1.8.9.jar;D:\Cheats\vape.jar" net.minecraft.client.main.Main"#,
                &norm
            ),
            vec![
                r"C:\MC\1.8.9.jar".to_string(),
                r"D:\Cheats\vape.jar".to_string()
            ]
        );
        assert_eq!(
            extract_paths_from_line(
                r#"Microsoft.Windows.Installer,arch="&#x2a;",version="5.1.0.0"C:\WINDOWS\SYSTEM32\msi.dll"#,
                &norm
            ),
            vec![r"C:\WINDOWS\SYSTEM32\msi.dll".to_string()]
        );
    }

    #[test]
    fn test_real_c_search_results_50mb_if_present() {
        let p = Path::new(DEFAULT_SEARCH_RESULTS_PATH);
        if !p.exists() {
            return;
        }
        let t0 = std::time::Instant::now();
        let paths = parse_paths_from_file(p).expect("must parse C:\\Search results.txt cleanly");
        let elapsed = t0.elapsed();
        println!(
            "Parsed C:\\Search results.txt -> {} unique paths in {:.2?}",
            paths.len(),
            elapsed
        );
        assert!(!paths.is_empty());
    }
}
