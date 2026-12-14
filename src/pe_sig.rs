use crate::file_format::{self, FileFormat};
use crate::usn_replace::format_filetime;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ptr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureStatus {
    Signed,
    NotSigned,
    InvalidSignature,
    Unverified,
    SignerMatch,
    NotMz,
    Unknown,
    Deleted,
}

impl SignatureStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureStatus::Signed => "Signed",
            SignatureStatus::NotSigned => "Not signed",
            SignatureStatus::InvalidSignature => "Invalid digest",
            SignatureStatus::Unverified => "Unverified",
            SignatureStatus::SignerMatch => "Signer match",
            SignatureStatus::NotMz => "Not MZ",
            SignatureStatus::Unknown => "Unavailable",
            SignatureStatus::Deleted => "Deleted",
        }
    }

    pub fn is_unsigned_or_suspicious(&self) -> bool {
        matches!(
            self,
            SignatureStatus::NotSigned | SignatureStatus::InvalidSignature
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Exe64,
    Exe32,
    Dll64,
    Dll32,
    Driver64,
    Driver32,
    DamagedPe,
    JarZip,
    Prefetch,
    Shortcut,
    Recognized(FileFormat),
    NonMz,
    Directory,
    Unknown,
    Deleted,
}

impl FileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileKind::Exe64 => "EXE x64",
            FileKind::Exe32 => "EXE x86",
            FileKind::Dll64 => "DLL x64",
            FileKind::Dll32 => "DLL x86",
            FileKind::Driver64 => "DRV x64",
            FileKind::Driver32 => "DRV x86",
            FileKind::DamagedPe => "Damaged PE",
            FileKind::JarZip => "ZIP/JAR",
            FileKind::Prefetch => "Prefetch",
            FileKind::Shortcut => "LNK",
            FileKind::Recognized(format) => format.label(),
            FileKind::NonMz => "Data",
            FileKind::Directory => "Folder",
            FileKind::Unknown => "Unknown",
            FileKind::Deleted => "Deleted",
        }
    }

    pub fn is_internal_dll(&self) -> bool {
        matches!(self, FileKind::Dll64 | FileKind::Dll32)
    }

    pub fn is_internal_exe(&self) -> bool {
        matches!(self, FileKind::Exe64 | FileKind::Exe32)
    }

    pub fn is_internal_driver(&self) -> bool {
        matches!(self, FileKind::Driver64 | FileKind::Driver32)
    }

    pub fn is_any_mz(&self) -> bool {
        matches!(
            self,
            FileKind::Exe64
                | FileKind::Exe32
                | FileKind::Dll64
                | FileKind::Dll32
                | FileKind::Driver64
                | FileKind::Driver32
                | FileKind::DamagedPe
        )
    }

    pub fn is_zip_container(self) -> bool {
        self == FileKind::JarZip
            || matches!(self, FileKind::Recognized(format) if format.is_zip_subtype())
    }

    pub fn has_active_content(self) -> bool {
        self.is_any_mz()
            || self == FileKind::Shortcut
            || matches!(self, FileKind::Recognized(format) if format.is_active())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceReason {
    OnDisk,
    FileDeleted,
    FolderDeleted,
    UnmountedDrive,
    LockedInUse,
    AccessDenied,
    Unreadable,
}

impl PresenceReason {
    pub fn label(&self) -> &'static str {
        match self {
            PresenceReason::OnDisk => "On Disk",
            PresenceReason::FileDeleted => "File Missing",
            PresenceReason::FolderDeleted => "Folder Missing",
            PresenceReason::UnmountedDrive => "USB / Drive Unmounted",
            PresenceReason::LockedInUse => "In Use (Locked)",
            PresenceReason::AccessDenied => "Access Denied",
            PresenceReason::Unreadable => "Unreadable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdsStreamInfo {
    pub name: String,
    pub size: u64,
    pub is_mz: bool,
}

#[derive(Debug, Clone)]
pub struct ZoneOriginInfo {
    pub zone_id: Option<u8>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

impl ZoneOriginInfo {
    pub fn display_summary(&self) -> String {
        if let Some(url) = &self.host_url {
            if let Some(ref_url) = &self.referrer_url {
                format!("{url}  (via {ref_url})")
            } else {
                url.clone()
            }
        } else if let Some(ref_url) = &self.referrer_url {
            ref_url.clone()
        } else if let Some(z) = self.zone_id {
            match z {
                3 => "Internet Download (ZoneId=3)".to_string(),
                4 => "Restricted Untrusted Site (ZoneId=4)".to_string(),
                _ => format!("ZoneId={z}"),
            }
        } else {
            "Zone.Identifier present".to_string()
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeSectionSummary {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f32,
    pub is_exec: bool,
    pub is_write: bool,
}

#[derive(Debug, Clone)]
pub struct PePackingInfo {
    pub is_packed: bool,
    pub verdict_short: Option<String>,
    pub reasons: Vec<String>,
    pub is_dotnet: bool,
    pub import_dlls: usize,
    pub import_funcs: usize,
    pub export_funcs: usize,
    pub overlay_size: u64,
    pub overlay_entropy: Option<f32>,
    pub sections: Vec<PeSectionSummary>,
}

#[derive(Debug, Clone)]
pub struct FileHeaderInfo {
    pub exists: bool,
    pub presence: PresenceReason,
    pub is_directory: bool,
    pub is_mz: bool,
    pub kind: FileKind,
    pub file_size: u64,
    pub modified_time: Option<String>,
    pub entropy: Option<f32>,
    pub sha256: Option<String>,
    pub extension_mismatch: Option<String>,
    pub damaged_pe_detail: Option<String>,
    pub packing: Option<PePackingInfo>,
    pub ads_streams: Vec<AdsStreamInfo>,
    pub zone_origin: Option<ZoneOriginInfo>,
}

#[derive(Debug, Clone)]
pub struct SignatureResult {
    pub status: SignatureStatus,
    pub signer: Option<String>,
    pub thumbprint_sha1: Option<String>,
}

const KNOWN_CHEAT_SIGNERS: &[&str] = &[
    "manthe industries, llc",
    "slinkware",
    "amstion limited",
    "55.604.504 rafael ferreira de carvalho",
];

pub const MAX_SHA256_FILE_SIZE: u64 = 128 * 1024 * 1024;
const MAX_ENTROPY_SAMPLE: usize = 1024 * 1024;

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn to_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn compute_entropy_and_sha256(
    file: &mut File,
    first_chunk: &[u8],
    file_size: u64,
) -> (Option<f32>, Option<String>) {
    if file_size == 0 || first_chunk.is_empty() {
        return (
            Some(0.0),
            if file_size == 0 {
                Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string())
            } else {
                None
            },
        );
    }

    let do_hash = file_size <= MAX_SHA256_FILE_SIZE;
    let mut sha256_hasher = if do_hash { Some(Sha256::new()) } else { None };

    let mut counts = [0u32; 256];
    let mut entropy_bytes = 0usize;
    let mut bytes_read = first_chunk.len() as u64;

    let ent_take = first_chunk.len().min(MAX_ENTROPY_SAMPLE);
    for &b in &first_chunk[..ent_take] {
        counts[b as usize] += 1;
    }
    entropy_bytes += ent_take;

    if let Some(h256) = sha256_hasher.as_mut() {
        h256.update(first_chunk);
    }

    let need_more_entropy =
        (file_size as usize) > first_chunk.len() && entropy_bytes < MAX_ENTROPY_SAMPLE;
    let need_more_hash = do_hash && file_size > (first_chunk.len() as u64);

    if (need_more_entropy || need_more_hash) && file.seek(SeekFrom::Start(bytes_read)).is_ok() {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if !need_more_hash && entropy_bytes >= MAX_ENTROPY_SAMPLE {
                break;
            }
            let remaining = file_size.saturating_sub(bytes_read);
            if remaining == 0 {
                break;
            }
            let chunk_len = remaining.min(buf.len() as u64) as usize;
            match file.read(&mut buf[..chunk_len]) {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
                Ok(n) => {
                    if let Some(h256) = sha256_hasher.as_mut() {
                        h256.update(&buf[..n]);
                    }
                    if entropy_bytes < MAX_ENTROPY_SAMPLE {
                        let rem = (MAX_ENTROPY_SAMPLE - entropy_bytes).min(n);
                        for &b in &buf[..rem] {
                            counts[b as usize] += 1;
                        }
                        entropy_bytes += rem;
                    }
                    bytes_read += n as u64;
                }
            }
        }
    }

    let entropy = (entropy_bytes > 0
        && entropy_bytes as u64 == file_size.min(MAX_ENTROPY_SAMPLE as u64))
    .then(|| histogram_entropy(&counts, entropy_bytes));

    let complete = do_hash
        && bytes_read == file_size
        && file
            .metadata()
            .is_ok_and(|metadata| metadata.len() == file_size);
    let sha256 = sha256_hasher
        .filter(|_| complete)
        .map(|h| to_hex_lower(&h.finalize()));

    (entropy, sha256)
}

pub const MAX_PACKING_FILE_SIZE: u64 = 96 * 1024 * 1024;
const MAX_SECTION_ENTROPY_SAMPLE: usize = 512 * 1024;

fn compute_prefix_entropy(data: &[u8]) -> f32 {
    let mut counts = [0u32; 256];
    let sample = &data[..data.len().min(MAX_ENTROPY_SAMPLE)];
    for &byte in sample {
        counts[byte as usize] += 1;
    }
    histogram_entropy(&counts, sample.len())
}

fn compute_slice_entropy(slice: &[u8]) -> f32 {
    if slice.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let sampled = slice.len().min(MAX_SECTION_ENTROPY_SAMPLE);
    if sampled == slice.len() {
        for &byte in slice {
            counts[byte as usize] += 1;
        }
    } else {
        for i in 0..MAX_SECTION_ENTROPY_SAMPLE {
            let index =
                (i as u64 * slice.len() as u64 / MAX_SECTION_ENTROPY_SAMPLE as u64) as usize;
            counts[slice[index] as usize] += 1;
        }
    }
    histogram_entropy(&counts, sampled)
}

fn histogram_entropy(counts: &[u32; 256], sampled: usize) -> f32 {
    let total_f = sampled as f64;
    let mut ent = 0.0f64;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / total_f;
            ent -= p * p.log2();
        }
    }
    (ent as f32).clamp(0.0, 8.0)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let end = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= end {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

#[derive(Clone, Copy)]
struct RawSection {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn data_at_rva<'a>(rva: u32, sections: &[RawSection], data: &'a [u8]) -> Option<&'a [u8]> {
    if rva == 0 {
        return None;
    }
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if span == 0 {
            continue;
        }
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                let offset = s.raw_ptr.checked_add(delta)? as usize;
                let end = s.raw_ptr.checked_add(s.raw_size)? as usize;
                return data.get(offset..end);
            }
        }
    }
    None
}

pub fn analyze_pe_packing_bytes(data: &[u8]) -> Option<PePackingInfo> {
    let len = data.len();
    if len < 0x60 || data[0] != b'M' || data[1] != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if e_lfanew < 0x40
        || e_lfanew.saturating_add(26) > len
        || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0"
    {
        return None;
    }

    let coff = e_lfanew + 4;
    let num_sections = u16::from_le_bytes([data[coff + 2], data[coff + 3]]) as usize;
    let opt_size = u16::from_le_bytes([data[coff + 16], data[coff + 17]]) as usize;
    let opt = coff + 20;
    if opt.saturating_add(opt_size) > len || opt_size < 24 || num_sections == 0 || num_sections > 96
    {
        return None;
    }

    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let is_64 = match magic {
        0x020B => true,
        0x010B => false,
        _ => return None,
    };

    let (num_rva_off, dd_off) = if is_64 {
        (108usize, 112usize)
    } else {
        (92usize, 96usize)
    };
    if opt_size < dd_off {
        return None;
    }
    let mut data_dirs = [(0u32, 0u32); 16];
    if opt_size >= dd_off {
        let count = if opt_size >= num_rva_off + 4 {
            u32::from_le_bytes([
                data[opt + num_rva_off],
                data[opt + num_rva_off + 1],
                data[opt + num_rva_off + 2],
                data[opt + num_rva_off + 3],
            ]) as usize
        } else {
            0
        }
        .min(16);

        for (i, slot) in data_dirs.iter_mut().enumerate().take(count) {
            let base = opt + dd_off + i * 8;
            if base + 8 > opt + opt_size || base + 8 > len {
                break;
            }
            let rva =
                u32::from_le_bytes([data[base], data[base + 1], data[base + 2], data[base + 3]]);
            let sz = u32::from_le_bytes([
                data[base + 4],
                data[base + 5],
                data[base + 6],
                data[base + 7],
            ]);
            *slot = (rva, sz);
        }
    }

    let is_dotnet = data_dirs[14].0 != 0 && data_dirs[14].1 != 0;

    let sec_table = opt + opt_size;
    if sec_table + num_sections * 40 > len {
        return None;
    }
    let mut sections = Vec::with_capacity(num_sections);
    let mut raw_sections = Vec::with_capacity(num_sections);
    let mut max_section_raw_end = 0u64;

    for i in 0..num_sections {
        let sb = sec_table + i * 40;
        let raw_name = &data[sb..sb + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end])
            .trim()
            .to_string();
        let virtual_size =
            u32::from_le_bytes([data[sb + 8], data[sb + 9], data[sb + 10], data[sb + 11]]);
        let virtual_address =
            u32::from_le_bytes([data[sb + 12], data[sb + 13], data[sb + 14], data[sb + 15]]);
        let raw_size =
            u32::from_le_bytes([data[sb + 16], data[sb + 17], data[sb + 18], data[sb + 19]]);
        let raw_ptr =
            u32::from_le_bytes([data[sb + 20], data[sb + 21], data[sb + 22], data[sb + 23]]);
        let chars =
            u32::from_le_bytes([data[sb + 36], data[sb + 37], data[sb + 38], data[sb + 39]]);

        let is_exec = (chars & 0x2000_0000) != 0;
        let is_write = (chars & 0x8000_0000) != 0;

        let entropy = if raw_size > 0 {
            let start = raw_ptr as usize;
            let end = start.checked_add(raw_size as usize)?;
            if start == 0 || end > len {
                return None;
            }
            compute_slice_entropy(&data[start..end])
        } else {
            0.0
        };

        if raw_size > 0 {
            let raw_end = (raw_ptr as u64).saturating_add(raw_size as u64);
            if raw_end > max_section_raw_end && raw_end <= len as u64 {
                max_section_raw_end = raw_end;
            }
        }

        raw_sections.push(RawSection {
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
        });
        sections.push(PeSectionSummary {
            name,
            virtual_size,
            raw_size,
            entropy,
            is_exec,
            is_write,
        });
    }

    let mut import_dlls = 0usize;
    let mut import_funcs = 0usize;
    let mut imports_valid = data_dirs[1].0 == 0 && data_dirs[1].1 == 0;
    if let Some(imports) = data_at_rva(data_dirs[1].0, &raw_sections, data) {
        let mut valid_thunks = true;
        let directory_size = (data_dirs[1].1 as usize).min(imports.len());
        for descriptor in imports[..directory_size].chunks_exact(20).take(256) {
            if descriptor.iter().all(|&b| b == 0) {
                imports_valid = valid_thunks;
                break;
            }
            import_dlls += 1;
            let original = u32::from_le_bytes(descriptor[0..4].try_into().unwrap());
            let first = u32::from_le_bytes(descriptor[16..20].try_into().unwrap());
            let thunk_rva = if original != 0 { original } else { first };
            if let Some(thunks) = data_at_rva(thunk_rva, &raw_sections, data) {
                let step = if is_64 { 8 } else { 4 };
                let count = thunks
                    .chunks_exact(step)
                    .take(4096)
                    .take_while(|entry| entry.iter().any(|&b| b != 0))
                    .count();
                import_funcs += count;
                valid_thunks &= count < thunks.len() / step && count < 4096;
            } else {
                valid_thunks = false;
            }
        }
    }

    let mut export_funcs = 0usize;
    if data_dirs[0].0 != 0 {
        if let Some(exports) = data_at_rva(data_dirs[0].0, &raw_sections, data) {
            if exports.len() >= 40 {
                let n_funcs = u32::from_le_bytes(exports[20..24].try_into().unwrap()) as usize;
                let n_names = u32::from_le_bytes(exports[24..28].try_into().unwrap()) as usize;
                export_funcs = n_funcs.max(n_names);
            }
        }
    }

    let mut overlay_size = 0u64;
    let mut overlay_entropy = None;
    if max_section_raw_end > 0 && (len as u64) > max_section_raw_end {
        let cert_off = data_dirs[4].0 as u64;
        let cert_sz = data_dirs[4].1 as u64;
        let (ovl_start, ovl_end) = if cert_off >= max_section_raw_end && cert_sz > 0 {
            let before_cert = cert_off.saturating_sub(max_section_raw_end);
            let after_cert_start = cert_off.saturating_add(cert_sz).min(len as u64);
            let after_cert = (len as u64).saturating_sub(after_cert_start);
            if before_cert >= after_cert {
                (max_section_raw_end as usize, (cert_off as usize).min(len))
            } else {
                (after_cert_start as usize, len)
            }
        } else {
            (max_section_raw_end as usize, len)
        };
        if ovl_end > ovl_start {
            let sz = (ovl_end - ovl_start) as u64;
            if sz > 32 {
                overlay_size = sz;
                overlay_entropy = Some(compute_slice_entropy(&data[ovl_start..ovl_end]));
            }
        }
    }

    let mut verdict_short: Option<String> = None;
    let mut reasons: Vec<String> = Vec::new();

    for s in &sections {
        let nl = s.name.to_ascii_lowercase();
        let known = match nl.as_str() {
            ".vmp0" | ".vmp1" | ".vmp2" | ".vmp3" => Some("VMProtect"),
            ".themida" | ".winlice" | ".oreans" | ".vlizer" => Some("Themida"),
            "upx0" | "upx1" | "upx2" | "upx!" => Some("UPX"),
            ".enigma1" | ".enigma2" => Some("Enigma"),
            ".aspack" | ".adata" | ".aspr" => Some("ASPack"),
            ".mpress1" | ".mpress2" => Some("MPRESS"),
            ".nsp0" | ".nsp1" => Some("NsPack"),
            ".pec1" | ".pec2" => Some("PECompact"),
            ".petite" => Some("Petite"),
            ".obsidiu" => Some("Obsidium"),
            ".shield" => Some("PEShield"),
            _ => None,
        };
        if let Some(packer) = known {
            if verdict_short.is_none() {
                verdict_short = Some(packer.to_string());
            }
            let msg = format!(
                "Known protector section '{}' ({packer}, entropy {:.2})",
                s.name, s.entropy
            );
            if !reasons.contains(&msg) {
                reasons.push(msg);
            }
        }
    }

    if overlay_size >= 8
        && contains_bytes(
            &data[max_section_raw_end as usize..],
            b"MEI\x0C\x0B\x0A\x0B\x0E",
        )
        && contains_bytes(data, b"_MEIPASS")
        && (contains_bytes(data, b"PYINSTALLER_")
            || contains_bytes(data, b"pyi-runtime-tmpdir")
            || contains_bytes(data, b"pyi-python-flag"))
    {
        if verdict_short.is_none() {
            verdict_short = Some("PyInstaller".to_string());
        }
        reasons.push("PyInstaller bundled Python executable (_MEIPASS)".to_string());
    }

    let has_exec_section = sections.iter().any(|s| s.is_exec);
    let has_empty_exec_stub = sections
        .iter()
        .any(|s| s.is_exec && s.raw_size == 0 && s.virtual_size >= 4096);
    let high_ent_exec = sections
        .iter()
        .find(|s| s.is_exec && s.raw_size >= 8192 && s.entropy >= 7.20);

    if has_empty_exec_stub {
        if let Some(hs) = high_ent_exec {
            if verdict_short.is_none() {
                verdict_short = Some("Executable stub".to_string());
            }
            reasons.push(format!(
                "Empty executable section with a high-entropy executable section '{}' ({:.2})",
                hs.name, hs.entropy
            ));
        }
    }

    for s in &sections {
        if s.is_exec && s.is_write {
            let high_ent = s.raw_size >= 4096 && s.entropy >= 7.00;
            let empty_stub = s.raw_size == 0 && s.virtual_size >= 4096;
            if high_ent || empty_stub && high_ent_exec.is_some() {
                if verdict_short.is_none() {
                    verdict_short = Some("RWX section".to_string());
                }
                reasons.push(format!(
                    "Writable+Executable [RWX] section '{}' (raw {} B, virtual {} B, entropy {:.2}, imports: {})",
                    s.name, s.raw_size, s.virtual_size, s.entropy, import_funcs
                ));
            }
        }
    }

    if !is_dotnet && has_exec_section && imports_valid && import_funcs <= 4 {
        if let Some(section) = high_ent_exec {
            if verdict_short.is_none() {
                verdict_short = Some("Sparse imports".to_string());
            }
            reasons.push(format!(
                "{import_funcs} imports and a high-entropy executable section '{}' ({:.2})",
                section.name, section.entropy
            ));
        }
    }

    if is_dotnet {
        if contains_bytes(data, b"ConfuserEx") || contains_bytes(data, b"Confuser.Core") {
            if verdict_short.is_none() {
                verdict_short = Some("ConfuserEx".to_string());
            }
            reasons.push(".NET ConfuserEx obfuscator signature".to_string());
        } else if contains_bytes(data, b".NETReactor") {
            if verdict_short.is_none() {
                verdict_short = Some(".NET Reactor".to_string());
            }
            reasons.push(".NET Reactor protector signature".to_string());
        } else if let Some(ts) = sections
            .iter()
            .find(|s| s.is_exec && s.raw_size >= 16384 && s.entropy >= 7.68)
        {
            if verdict_short.is_none() {
                verdict_short = Some(".NET Packed".to_string());
            }
            reasons.push(format!(
                "Packed/encrypted .NET CLR section '{}' (entropy {:.2})",
                ts.name, ts.entropy
            ));
        }
    }

    if overlay_size >= 131_072 {
        if let Some(ovl_ent) = overlay_entropy {
            if ovl_ent >= 7.80 {
                reasons.push(format!(
                    "High-entropy overlay ({:.2} MB, entropy {:.2})",
                    overlay_size as f64 / (1024.0 * 1024.0),
                    ovl_ent
                ));
            } else if ovl_ent < 0.10 {
                reasons.push(format!(
                    "Low-entropy overlay ({:.2} MB, entropy {:.2})",
                    overlay_size as f64 / (1024.0 * 1024.0),
                    ovl_ent
                ));
            }
        }
    }

    let is_packed = verdict_short.is_some();

    Some(PePackingInfo {
        is_packed,
        verdict_short,
        reasons,
        is_dotnet,
        import_dlls,
        import_funcs,
        export_funcs,
        overlay_size,
        overlay_entropy,
        sections,
    })
}

fn classify_non_mz(reader: &mut (impl Read + Seek), header: &[u8], file_size: u64) -> FileKind {
    const SHELL_LINK_HEADER: &[u8] =
        b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46";
    if file_format::is_zip(header, file_size) {
        file_format::zip_subtype(reader, file_size).map_or(FileKind::JarZip, FileKind::Recognized)
    } else if header.starts_with(b"MAM\x04")
        || header.starts_with(b"MAM\x84")
        || header.get(4..8) == Some(b"SCCA")
    {
        FileKind::Prefetch
    } else if header.len() >= 0x4C && header.starts_with(SHELL_LINK_HEADER) {
        FileKind::Shortcut
    } else {
        file_format::inspect_non_pe(reader, header, file_size)
            .map_or(FileKind::NonMz, FileKind::Recognized)
    }
}

const ZIP_EXTENSIONS: &[&str] = &[
    "zip",
    "jar",
    "war",
    "ear",
    "aar",
    "apk",
    "aab",
    "xapk",
    "ipa",
    "epub",
    "cbz",
    "xpi",
    "vsix",
    "docx",
    "docm",
    "dotx",
    "dotm",
    "xlsx",
    "xlsm",
    "xltx",
    "xltm",
    "xlsb",
    "xlam",
    "pptx",
    "pptm",
    "ppsx",
    "ppsm",
    "potx",
    "potm",
    "odt",
    "ods",
    "odp",
    "kmz",
    "nupkg",
    "whl",
    "mcpack",
    "mcaddon",
    "msix",
    "appx",
    "appxbundle",
    "msixbundle",
];
const PE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "asi", "ocx", "cpl", "efi", "pyd",
];

pub fn detect_extension_mismatch(path: &str, kind: FileKind, file_size: u64) -> Option<String> {
    let filename = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    let ext = file_format::extension(&filename);
    if matches!(
        ext,
        "exe" | "scr" | "bat" | "cmd" | "ps1" | "js" | "vbs" | "lnk"
    ) && let Some((stem, _)) = filename.rsplit_once('.')
        && matches!(
            file_format::extension(stem),
            "pdf"
                | "zip"
                | "rar"
                | "7z"
                | "jpg"
                | "jpeg"
                | "png"
                | "gif"
                | "doc"
                | "docx"
                | "xls"
                | "xlsx"
                | "txt"
        )
    {
        return Some(format!(
            "Double extension: .{}.{ext}",
            file_format::extension(stem)
        ));
    }

    let reported_mismatch = |label: &str| {
        if ext.is_empty() {
            format!("{label} content with no extension")
        } else {
            format!("{label} content in .{ext} file")
        }
    };
    let claimed = || {
        if PE_EXTENSIONS.contains(&ext) {
            Some("PE")
        } else if ZIP_EXTENSIONS.contains(&ext) {
            Some("ZIP container")
        } else if matches!(ext, "lnk" | "pf") {
            Some(if ext == "lnk" {
                "Windows shortcut"
            } else {
                "Prefetch"
            })
        } else {
            file_format::expected_format(ext)
        }
    };

    match kind {
        FileKind::Dll64 | FileKind::Dll32 => {
            const VALID_DLL_EXTS: &[&str] = &[
                "dll", "ocx", "cpl", "asi", "pyd", "drv", "ime", "ax", "tsp", "mun", "rll", "ds",
                "flt", "winmd", "acm", "scr", "sys",
            ];
            if ext.is_empty() {
                Some("Real DLL with no extension".to_string())
            } else if !VALID_DLL_EXTS.contains(&ext) {
                Some(format!("Real DLL disguised as .{ext}"))
            } else {
                None
            }
        }
        FileKind::Exe64 | FileKind::Exe32 => {
            const VALID_EXE_EXTS: &[&str] = &["exe", "scr", "com", "pif", "efi", "bin"];
            if ext.is_empty() {
                Some("Real EXE with no extension".to_string())
            } else if !VALID_EXE_EXTS.contains(&ext) {
                Some(format!("Real EXE disguised as .{ext}"))
            } else {
                None
            }
        }
        FileKind::Driver64 | FileKind::Driver32 => {
            const VALID_DRV_EXTS: &[&str] = &["sys", "efi", "exe"];
            if ext.is_empty() {
                Some("Real Driver with no extension".to_string())
            } else if !VALID_DRV_EXTS.contains(&ext) {
                Some(format!("Real Driver disguised as .{ext}"))
            } else {
                None
            }
        }
        FileKind::JarZip => (!ZIP_EXTENSIONS.contains(&ext)).then(|| reported_mismatch("ZIP")),
        FileKind::Shortcut => (ext != "lnk").then(|| reported_mismatch("Windows shortcut")),
        FileKind::Prefetch => (ext != "pf").then(|| reported_mismatch("Prefetch")),
        FileKind::Recognized(FileFormat::Empty) => {
            claimed().map(|label| format!("Empty .{ext} file; expected {label}"))
        }
        FileKind::Recognized(FileFormat::Log | FileFormat::Json) => claimed()
            .filter(
                |_| !matches!(kind, FileKind::Recognized(format) if format.accepts_extension(ext)),
            )
            .map(|_| reported_mismatch(kind.as_str())),
        FileKind::Recognized(format) => {
            (!format.accepts_extension(ext)).then(|| reported_mismatch(format.label()))
        }
        FileKind::NonMz if PE_EXTENSIONS.contains(&ext) && file_size > 0 => {
            Some(format!("Not PE inside (.{ext})"))
        }
        FileKind::NonMz => {
            claimed().map(|label| format!("Expected {label} for .{ext}; header unrecognized"))
        }
        FileKind::DamagedPe if !PE_EXTENSIONS.contains(&ext) => Some(reported_mismatch("MZ")),
        _ => None,
    }
}

#[cfg(windows)]
pub fn inspect_ads_streams(path: &str) -> (Vec<AdsStreamInfo>, Option<ZoneOriginInfo>) {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    let wide = to_wide(path);
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    let h_find = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            &mut data as *mut _ as *mut _,
            0,
        )
    };
    if h_find == INVALID_HANDLE_VALUE || h_find.is_null() {
        return (Vec::new(), None);
    }

    let mut hidden_streams = Vec::new();
    let mut has_zone_id = false;

    loop {
        let len = data
            .cStreamName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cStreamName.len());
        let raw_stream = String::from_utf16_lossy(&data.cStreamName[..len]);
        let lower = raw_stream.to_ascii_lowercase();
        if lower != "::$data" && !raw_stream.is_empty() {
            let clean_name = raw_stream
                .strip_suffix(":$DATA")
                .or_else(|| raw_stream.strip_suffix(":$data"))
                .unwrap_or(&raw_stream)
                .to_string();

            if clean_name.eq_ignore_ascii_case(":Zone.Identifier") {
                has_zone_id = true;
            } else if !clean_name.eq_ignore_ascii_case(":encryptable")
                && !clean_name.eq_ignore_ascii_case(":favicon")
            {
                let full_ads_path = format!("{path}{clean_name}");
                let mut magic = [0u8; 2];
                let is_mz = File::open(&full_ads_path)
                    .and_then(|mut f| f.read(&mut magic))
                    .map(|n| n == 2 && &magic == b"MZ")
                    .unwrap_or(false);

                hidden_streams.push(AdsStreamInfo {
                    name: clean_name,
                    size: data.StreamSize.max(0) as u64,
                    is_mz,
                });
            }
        }

        data = unsafe { std::mem::zeroed() };
        if unsafe { FindNextStreamW(h_find, &mut data as *mut _ as *mut _) } == 0 {
            break;
        }
    }

    unsafe {
        FindClose(h_find);
    }

    let zone_origin = if has_zone_id {
        parse_zone_identifier(path)
    } else {
        None
    };

    (hidden_streams, zone_origin)
}

#[cfg(not(windows))]
pub fn inspect_ads_streams(_path: &str) -> (Vec<AdsStreamInfo>, Option<ZoneOriginInfo>) {
    (Vec::new(), None)
}

fn parse_zone_identifier(path: &str) -> Option<ZoneOriginInfo> {
    let zone_path = format!("{path}:Zone.Identifier");
    let mut f = File::open(&zone_path).ok()?;
    let mut buf = [0u8; 4096];
    let n = f.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let mut zone_id = None;
    let mut host_url = None;
    let mut referrer_url = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ZoneId=") {
            zone_id = val.trim().parse::<u8>().ok();
        } else if let Some(val) = trimmed.strip_prefix("HostUrl=") {
            let v = val.trim();
            if !v.is_empty() && v != "about:internet" {
                host_url = Some(v.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("ReferrerUrl=") {
            let v = val.trim();
            if !v.is_empty() {
                referrer_url = Some(v.to_string());
            }
        }
    }

    if zone_id.is_some() || host_url.is_some() || referrer_url.is_some() {
        Some(ZoneOriginInfo {
            zone_id,
            host_url,
            referrer_url,
        })
    } else {
        None
    }
}

#[cfg(windows)]
fn presence_from_lookup_error(path: &str, error: u32) -> PresenceReason {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_PATH_NOT_FOUND,
        ERROR_SHARING_VIOLATION,
    };
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    match error {
        ERROR_ACCESS_DENIED => PresenceReason::AccessDenied,
        ERROR_SHARING_VIOLATION => PresenceReason::LockedInUse,
        ERROR_INVALID_DRIVE => PresenceReason::UnmountedDrive,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
            if let Some(&letter) = path.as_bytes().first() {
                let letter = letter.to_ascii_uppercase();
                let mask = unsafe { GetLogicalDrives() };
                if path.as_bytes().get(1) == Some(&b':')
                    && letter.is_ascii_uppercase()
                    && mask != 0
                    && mask & (1 << (letter - b'A')) == 0
                {
                    return PresenceReason::UnmountedDrive;
                }
            }
            if error == ERROR_PATH_NOT_FOUND {
                PresenceReason::FolderDeleted
            } else {
                PresenceReason::FileDeleted
            }
        }
        _ => PresenceReason::Unreadable,
    }
}

fn unavailable_header(presence: PresenceReason, known_exists: bool) -> FileHeaderInfo {
    let missing = matches!(
        presence,
        PresenceReason::FileDeleted | PresenceReason::FolderDeleted
    );
    FileHeaderInfo {
        exists: known_exists && !missing && presence != PresenceReason::UnmountedDrive,
        presence,
        is_directory: false,
        is_mz: false,
        kind: if missing {
            FileKind::Deleted
        } else {
            FileKind::Unknown
        },
        file_size: 0,
        modified_time: None,
        entropy: None,
        sha256: None,
        extension_mismatch: None,
        damaged_pe_detail: None,
        packing: None,
        ads_streams: Vec::new(),
        zone_origin: None,
    }
}

#[cfg(windows)]
fn extract_last_write_time_str(path_wide: &[u16]) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesExW, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA,
    };

    let mut attr_data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileAttributesExW(
            path_wide.as_ptr(),
            GetFileExInfoStandard,
            &mut attr_data as *mut _ as *mut _,
        )
    };
    if ok == 0 {
        return None;
    }
    let ft = ((attr_data.ftLastWriteTime.dwHighDateTime as i64) << 32)
        | (attr_data.ftLastWriteTime.dwLowDateTime as i64);
    if ft > 0 {
        Some(format_filetime(ft))
    } else {
        None
    }
}

#[cfg(windows)]
pub fn inspect_file_header_ex(path: &str, unresolved_device_volume: bool) -> FileHeaderInfo {
    inspect_header(path, unresolved_device_volume, true)
}

#[cfg(windows)]
pub(crate) fn routine_header(path: &str) -> FileHeaderInfo {
    inspect_header(path, false, false)
}

#[cfg(windows)]
fn inspect_header(
    path: &str,
    unresolved_device_volume: bool,
    analyze_content: bool,
) -> FileHeaderInfo {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };

    if unresolved_device_volume {
        return unavailable_header(PresenceReason::UnmountedDrive, false);
    }
    let wide = to_wide(path);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let presence = presence_from_lookup_error(path, unsafe { GetLastError() });
        return unavailable_header(presence, false);
    }

    let modified_time = extract_last_write_time_str(&wide);
    let (ads_streams, zone_origin) = inspect_ads_streams(path);

    if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return FileHeaderInfo {
            exists: true,
            presence: PresenceReason::OnDisk,
            is_directory: true,
            is_mz: false,
            kind: FileKind::Directory,
            file_size: 0,
            modified_time,
            entropy: None,
            sha256: None,
            extension_mismatch: None,
            damaged_pe_detail: None,
            packing: None,
            ads_streams,
            zone_origin,
        };
    }

    let unreadable_with_metadata = |presence| {
        let mut header = unavailable_header(presence, true);
        if header.exists {
            header.modified_time = modified_time.clone();
            header.ads_streams = ads_streams.clone();
            header.zone_origin = zone_origin.clone();
        }
        header
    };
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(error) => {
            let presence = error
                .raw_os_error()
                .map_or(PresenceReason::Unreadable, |code| {
                    presence_from_lookup_error(path, code as u32)
                });
            return unreadable_with_metadata(presence);
        }
    };

    let Ok(metadata) = file.metadata() else {
        return unreadable_with_metadata(PresenceReason::Unreadable);
    };
    let file_size = metadata.len();
    let mut buf = [0u8; 4096];
    let n = file_size.min(buf.len() as u64) as usize;
    if file.read_exact(&mut buf[..n]).is_err() {
        return unreadable_with_metadata(PresenceReason::Unreadable);
    }

    if n < 2 || buf[0] != b'M' || buf[1] != b'Z' {
        let non_mz_kind = classify_non_mz(&mut file, &buf[..n], file_size);
        let (entropy, sha256) = if analyze_content {
            compute_entropy_and_sha256(&mut file, &buf[..n], file_size)
        } else {
            (None, None)
        };
        let extension_mismatch = detect_extension_mismatch(path, non_mz_kind, file_size);
        return FileHeaderInfo {
            exists: true,
            presence: PresenceReason::OnDisk,
            is_directory: false,
            is_mz: false,
            kind: non_mz_kind,
            file_size,
            modified_time,
            entropy,
            sha256,
            extension_mismatch,
            damaged_pe_detail: None,
            packing: None,
            ads_streams,
            zone_origin,
        };
    }

    let mut valid_pe = false;
    let mut is_dll = false;
    let mut is_64 = false;
    let mut is_native_driver = false;
    let mut damaged_reason: Option<String> = None;

    if n < 0x40 {
        damaged_reason = Some("DOS MZ header truncated (< 64 bytes)".to_string());
    } else {
        let e_lfanew = u32::from_le_bytes([buf[0x3C], buf[0x3D], buf[0x3E], buf[0x3F]]) as usize;
        if e_lfanew < 0x40 || (e_lfanew as u64) + 24 > file_size {
            damaged_reason = Some(format!(
                "Invalid or stomped e_lfanew offset (0x{e_lfanew:X}, file size {file_size})"
            ));
        } else {
            let mut pe_slice_buf = [0u8; 96];
            let to_read = (file_size - e_lfanew as u64).min(pe_slice_buf.len() as u64) as usize;
            let avail_len = if n.saturating_sub(e_lfanew) >= to_read {
                pe_slice_buf[..to_read].copy_from_slice(&buf[e_lfanew..e_lfanew + to_read]);
                to_read
            } else if file.seek(SeekFrom::Start(e_lfanew as u64)).is_ok() {
                file.read_exact(&mut pe_slice_buf[..to_read])
                    .map_or(0, |()| to_read)
            } else {
                0
            };

            if avail_len >= 24 && &pe_slice_buf[0..4] == b"PE\0\0" {
                let characteristics = u16::from_le_bytes([pe_slice_buf[22], pe_slice_buf[23]]);
                is_dll = (characteristics & 0x2000) != 0;
                let sections = u16::from_le_bytes([pe_slice_buf[6], pe_slice_buf[7]]) as u64;
                let optional_size = u16::from_le_bytes([pe_slice_buf[20], pe_slice_buf[21]]) as u64;
                let header_end = e_lfanew as u64 + 24 + optional_size + sections * 40;
                if !(1..=96).contains(&sections) {
                    damaged_reason = Some(format!("Invalid section count ({sections})"));
                } else if avail_len >= 94 && optional_size >= 96 && header_end <= file_size {
                    let opt_magic = u16::from_le_bytes([pe_slice_buf[24], pe_slice_buf[25]]);
                    if opt_magic == 0x020B && optional_size < 112 {
                        damaged_reason = Some("Truncated PE32+ optional header".into());
                    } else if opt_magic == 0x010B || opt_magic == 0x020B {
                        valid_pe = true;
                        is_64 = opt_magic == 0x020B;
                        let subsystem = u16::from_le_bytes([pe_slice_buf[92], pe_slice_buf[93]]);
                        if subsystem == 1 && !is_dll {
                            is_native_driver = true;
                        }
                    } else {
                        damaged_reason = Some(format!(
                            "Malformed OptionalHeader Magic (0x{opt_magic:04X})"
                        ));
                    }
                } else {
                    damaged_reason = Some("Truncated optional header or section table".to_string());
                }
            } else {
                damaged_reason = Some(
                    "MZ header present, but PE\\0\\0 signature missing or stomped".to_string(),
                );
            }
        }
    }

    let (entropy, sha256, packing) = if !analyze_content {
        (None, None, None)
    } else if valid_pe && file_size <= MAX_PACKING_FILE_SIZE {
        let snapshot = crate::file_io::with_file_snapshot(&file, MAX_PACKING_FILE_SIZE, |data| {
            if data.len() as u64 != file_size || !data.starts_with(&buf[..n]) {
                return None;
            }
            let entropy = compute_prefix_entropy(data);
            let digest = to_hex_lower(&Sha256::digest(data));
            Some((Some(entropy), Some(digest), analyze_pe_packing_bytes(data)))
        })
        .ok()
        .flatten()
        .flatten();
        match snapshot {
            Some(info) => info,
            None => return unreadable_with_metadata(PresenceReason::Unreadable),
        }
    } else {
        let (entropy, hash) = compute_entropy_and_sha256(&mut file, &buf[..n], file_size);
        (entropy, hash, None)
    };

    if analyze_content && valid_pe && file_size <= MAX_PACKING_FILE_SIZE && packing.is_none() {
        damaged_reason =
            Some("Section analysis incomplete. Check section bounds or file access.".into());
    }
    let kind = if !valid_pe {
        FileKind::DamagedPe
    } else if is_dll {
        if is_64 {
            FileKind::Dll64
        } else {
            FileKind::Dll32
        }
    } else if is_native_driver {
        if is_64 {
            FileKind::Driver64
        } else {
            FileKind::Driver32
        }
    } else if is_64 {
        FileKind::Exe64
    } else {
        FileKind::Exe32
    };

    let extension_mismatch = detect_extension_mismatch(path, kind, file_size);

    FileHeaderInfo {
        exists: true,
        presence: PresenceReason::OnDisk,
        is_directory: false,
        is_mz: true,
        kind,
        file_size,
        modified_time,
        entropy,
        sha256,
        extension_mismatch,
        damaged_pe_detail: damaged_reason,
        packing,
        ads_streams,
        zone_origin,
    }
}

#[cfg(test)]
pub fn inspect_file_header(path: &str) -> FileHeaderInfo {
    inspect_file_header_ex(path, false)
}

#[cfg(not(windows))]
pub fn inspect_file_header_ex(_path: &str, _unresolved_device_volume: bool) -> FileHeaderInfo {
    unavailable_header(PresenceReason::Unreadable, false)
}

#[cfg(windows)]
pub struct CatalogContext {
    h_cat_sha256: isize,
    h_cat_sha1: isize,
}

#[cfg(windows)]
impl CatalogContext {
    pub fn new() -> Self {
        use windows_sys::Win32::Security::Cryptography::Catalog::{
            CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
        };

        let mut h_cat_sha256: isize = 0;
        let mut h_cat_sha1: isize = 0;

        let alg_sha256 = to_wide("SHA256");
        unsafe {
            let _ = CryptCATAdminAcquireContext2(
                &mut h_cat_sha256,
                ptr::null(),
                alg_sha256.as_ptr(),
                ptr::null(),
                0,
            );
            let _ = CryptCATAdminAcquireContext(&mut h_cat_sha1, ptr::null(), 0);
        }

        Self {
            h_cat_sha256,
            h_cat_sha1,
        }
    }

    pub fn verify_catalog(
        &self,
        wide_path: &[u16],
    ) -> Result<Option<(String, Option<String>)>, ()> {
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileSizeEx,
            OPEN_EXISTING,
        };

        let h_file = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h_file == INVALID_HANDLE_VALUE || h_file.is_null() {
            return Err(());
        }

        let mut size_large: i64 = 0;
        let size_ok = unsafe { GetFileSizeEx(h_file, &mut size_large) };
        if size_ok == 0 || size_large > 128 * 1024 * 1024 {
            unsafe {
                CloseHandle(h_file);
            }
            return Err(());
        }

        let sha256 = self.verify_with_admin(self.h_cat_sha256, h_file, wide_path, true);
        let res = if matches!(sha256, Ok(Some(_))) {
            sha256
        } else {
            match self.verify_with_admin(self.h_cat_sha1, h_file, wide_path, false) {
                Ok(Some(signature)) => Ok(Some(signature)),
                Ok(None) => sha256,
                Err(()) => Err(()),
            }
        };

        unsafe {
            CloseHandle(h_file);
        }
        res
    }

    fn verify_with_admin(
        &self,
        h_cat_admin: isize,
        h_file: windows_sys::Win32::Foundation::HANDLE,
        wide_path: &[u16],
        use_v2: bool,
    ) -> Result<Option<(String, Option<String>)>, ()> {
        use windows_sys::Win32::Security::Cryptography::Catalog::{
            CATALOG_INFO, CryptCATAdminCalcHashFromFileHandle,
            CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
            CryptCATAdminReleaseCatalogContext, CryptCATCatalogInfoFromContext,
        };
        use windows_sys::Win32::Security::WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
            WINTRUST_DATA_0, WTD_CHOICE_CATALOG, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
            WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
        };

        if h_cat_admin == 0 {
            return Err(());
        }

        let mut hash_size: u32 = 0;
        let ok = unsafe {
            if use_v2 {
                CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin,
                    h_file,
                    &mut hash_size,
                    ptr::null_mut(),
                    0,
                )
            } else {
                CryptCATAdminCalcHashFromFileHandle(h_file, &mut hash_size, ptr::null_mut(), 0)
            }
        };
        if ok == 0 || hash_size == 0 || hash_size > 128 {
            return Err(());
        }

        let mut hash = vec![0u8; hash_size as usize];
        let ok = unsafe {
            if use_v2 {
                CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin,
                    h_file,
                    &mut hash_size,
                    hash.as_mut_ptr(),
                    0,
                )
            } else {
                CryptCATAdminCalcHashFromFileHandle(h_file, &mut hash_size, hash.as_mut_ptr(), 0)
            }
        };
        if ok == 0 {
            return Err(());
        }

        let mut h_cat_info = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                h_cat_admin,
                hash.as_mut_ptr(),
                hash_size,
                0,
                ptr::null_mut(),
            )
        };

        let found_catalog = h_cat_info != 0;
        let member_tag = to_wide(&to_hex_upper(&hash[..hash_size as usize]));
        let mut verified: Option<(String, Option<String>)> = None;

        while h_cat_info != 0 {
            let mut cat_info: CATALOG_INFO = unsafe { std::mem::zeroed() };
            cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;

            if unsafe { CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) } != 0 {
                let mut wtc: WINTRUST_CATALOG_INFO = unsafe { std::mem::zeroed() };
                wtc.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                wtc.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
                wtc.pbCalculatedFileHash = hash.as_mut_ptr();
                wtc.cbCalculatedFileHash = hash_size;
                wtc.pcwszMemberFilePath = wide_path.as_ptr();
                wtc.pcwszMemberTag = member_tag.as_ptr();
                wtc.hMemberFile = h_file;
                wtc.hCatAdmin = h_cat_admin;

                let mut wtd: WINTRUST_DATA = unsafe { std::mem::zeroed() };
                wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
                wtd.dwUIChoice = WTD_UI_NONE;
                wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wtd.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut wtc };
                wtd.dwStateAction = WTD_STATEACTION_VERIFY;

                let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let res = unsafe {
                    WinVerifyTrust(ptr::null_mut(), &mut action, &mut wtd as *mut _ as *mut _)
                };

                if res == 0 {
                    let (signer_opt, thumb_opt) = extract_signer_and_thumbprint(wtd.hWVTStateData);
                    let signer = signer_opt.unwrap_or_else(|| "Windows Catalog".to_string());
                    verified = Some((signer, thumb_opt));
                }

                wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                unsafe {
                    WinVerifyTrust(ptr::null_mut(), &mut action, &mut wtd as *mut _ as *mut _);
                }

                if verified.is_some() {
                    break;
                }
            }

            h_cat_info = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin,
                    hash.as_mut_ptr(),
                    hash_size,
                    0,
                    &mut h_cat_info,
                )
            };
        }

        if h_cat_info != 0 {
            unsafe {
                CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
            }
        }

        if found_catalog && verified.is_none() {
            Err(())
        } else {
            Ok(verified)
        }
    }
}

#[cfg(windows)]
impl Drop for CatalogContext {
    fn drop(&mut self) {
        use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATAdminReleaseContext;
        unsafe {
            if self.h_cat_sha256 != 0 {
                CryptCATAdminReleaseContext(self.h_cat_sha256, 0);
            }
            if self.h_cat_sha1 != 0 {
                CryptCATAdminReleaseContext(self.h_cat_sha1, 0);
            }
        }
    }
}

#[cfg(not(windows))]
pub struct CatalogContext;
#[cfg(not(windows))]
impl CatalogContext {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
#[link(name = "wintrust")]
unsafe extern "system" {
    fn WTHelperProvDataFromStateData(
        hstatedata: windows_sys::Win32::Foundation::HANDLE,
    ) -> *mut windows_sys::Win32::Security::WinTrust::CRYPT_PROVIDER_DATA;

    fn WTHelperGetProvSignerFromChain(
        pprovdata: *mut windows_sys::Win32::Security::WinTrust::CRYPT_PROVIDER_DATA,
        idxsigner: u32,
        fcountersigner: windows_sys::core::BOOL,
        idxcountersigner: u32,
    ) -> *mut windows_sys::Win32::Security::WinTrust::CRYPT_PROVIDER_SGNR;
}

#[cfg(windows)]
fn extract_signer_and_thumbprint(
    state_data: windows_sys::Win32::Foundation::HANDLE,
) -> (Option<String>, Option<String>) {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA1_HASH_PROP_ID, CertGetCertificateContextProperty,
        CertGetNameStringW,
    };
    use windows_sys::Win32::Security::WinTrust::WTHelperGetProvCertFromChain;

    if state_data.is_null() {
        return (None, None);
    }

    unsafe {
        let prov_data = WTHelperProvDataFromStateData(state_data);
        if prov_data.is_null() {
            return (None, None);
        }
        let prov_signer = WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0);
        if prov_signer.is_null() {
            return (None, None);
        }
        let prov_cert = WTHelperGetProvCertFromChain(prov_signer, 0);
        if prov_cert.is_null() || (*prov_cert).pCert.is_null() {
            return (None, None);
        }

        let cert = (*prov_cert).pCert;
        let mut buf = [0u16; 256];
        let len = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        let name = if len > 1 {
            let s = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        };

        let mut hash = [0u8; 20];
        let mut hash_len: u32 = 20;
        let ok = CertGetCertificateContextProperty(
            cert,
            CERT_SHA1_HASH_PROP_ID,
            hash.as_mut_ptr() as *mut _,
            &mut hash_len,
        );
        let thumbprint = if ok != 0 && hash_len == 20 {
            Some(to_hex_upper(&hash))
        } else {
            None
        };

        (name, thumbprint)
    }
}

#[cfg(windows)]
fn trust_status(code: i32) -> SignatureStatus {
    use windows_sys::Win32::Foundation::{TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE};
    match code {
        0 => SignatureStatus::Signed,
        TRUST_E_NOSIGNATURE => SignatureStatus::NotSigned,
        TRUST_E_BAD_DIGEST => SignatureStatus::InvalidSignature,
        _ => SignatureStatus::Unverified,
    }
}

#[cfg(windows)]
pub fn verify_signature(path: &str, cat_ctx: &CatalogContext) -> SignatureResult {
    use windows_sys::Win32::Security::Cryptography::{CERT_X500_NAME_STR, CertNameToStrW};
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE, WTHelperGetProvCertFromChain, WinVerifyTrust,
    };

    let wide = to_wide(path);

    let mut file_info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = wide.as_ptr();

    let mut wtd: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status =
        unsafe { WinVerifyTrust(ptr::null_mut(), &mut action, &mut wtd as *mut _ as *mut _) };

    let mut result = SignatureResult {
        status: trust_status(status),
        signer: None,
        thumbprint_sha1: None,
    };

    if status == 0 {
        let (signer, thumb) = extract_signer_and_thumbprint(wtd.hWVTStateData);
        result.signer = signer;
        result.thumbprint_sha1 = thumb;

        unsafe {
            let prov_data = WTHelperProvDataFromStateData(wtd.hWVTStateData);
            if !prov_data.is_null() {
                let prov_signer = WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0);
                if !prov_signer.is_null() {
                    let prov_cert = WTHelperGetProvCertFromChain(prov_signer, 0);
                    if !prov_cert.is_null() && !(*prov_cert).pCert.is_null() {
                        let signing_cert = (*prov_cert).pCert;

                        if !(*signing_cert).pCertInfo.is_null() {
                            let mut subj_buf = [0u16; 512];
                            let n = CertNameToStrW(
                                (*signing_cert).dwCertEncodingType,
                                &(*(*signing_cert).pCertInfo).Subject,
                                CERT_X500_NAME_STR,
                                subj_buf.as_mut_ptr(),
                                subj_buf.len() as u32,
                            );
                            if n > 1 {
                                let subj = String::from_utf16_lossy(&subj_buf[..(n as usize - 1)])
                                    .to_lowercase();
                                for &cheat in KNOWN_CHEAT_SIGNERS {
                                    if subj.contains(cheat) {
                                        result.status = SignatureStatus::SignerMatch;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(ptr::null_mut(), &mut action, &mut wtd as *mut _ as *mut _);
    }

    if result.status == SignatureStatus::NotSigned {
        match cat_ctx.verify_catalog(&wide) {
            Ok(Some((cat_signer, cat_thumb))) => {
                result.status = SignatureStatus::Signed;
                result.signer = Some(cat_signer);
                result.thumbprint_sha1 = cat_thumb;
            }
            Ok(None) => {}
            Err(()) => result.status = SignatureStatus::Unverified,
        }
    }

    result
}

#[cfg(not(windows))]
pub fn verify_signature(_path: &str, _cat_ctx: &CatalogContext) -> SignatureResult {
    SignatureResult {
        status: SignatureStatus::NotSigned,
        signer: None,
        thumbprint_sha1: None,
    }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut h_token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size: u32 = 0;
        let ok = GetTokenInformation(
            h_token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        );
        CloseHandle(h_token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> bool {
    use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let compat_var = to_wide("__COMPAT_LAYER");
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let ret = unsafe {
        SetEnvironmentVariableW(compat_var.as_ptr(), ptr::null());
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (ret as isize) > 32
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> bool {
    false
}

#[cfg(windows)]
pub fn enforce_admin_or_exit() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

    if is_elevated() {
        return;
    }
    if relaunch_as_admin() {
        std::process::exit(0);
    }
    let title = to_wide("Administrator Required");
    let body = to_wide(
        "Reading the NTFS USN Journal requires administrator privileges.\nPlease confirm the UAC prompt to launch.",
    );
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
    std::process::exit(1);
}

#[cfg(not(windows))]
pub fn enforce_admin_or_exit() {}

#[cfg(windows)]
pub fn open_url_in_default_browser(url: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb = to_wide("open");
    let target = to_wide(url);
    unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

#[cfg(not(windows))]
pub fn open_url_in_default_browser(_url: &str) {}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn trust_errors_do_not_claim_absent_or_forged_signatures() {
        use windows_sys::Win32::Foundation::{
            CERT_E_UNTRUSTEDROOT, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE,
        };
        assert_eq!(trust_status(0), SignatureStatus::Signed);
        assert_eq!(
            trust_status(TRUST_E_NOSIGNATURE),
            SignatureStatus::NotSigned
        );
        assert_eq!(
            trust_status(TRUST_E_BAD_DIGEST),
            SignatureStatus::InvalidSignature
        );
        assert_eq!(
            trust_status(CERT_E_UNTRUSTEDROOT),
            SignatureStatus::Unverified
        );
        assert_eq!(trust_status(1), SignatureStatus::Unverified);
    }

    #[test]
    fn detects_conflicting_extensions_and_disguised_names() {
        for (name, kind) in [
            ("example.obj", FileKind::Dll64),
            ("example.rlib", FileKind::Exe64),
            ("example.rlib", FileKind::NonMz),
            ("example.obj", FileKind::Recognized(FileFormat::Rar)),
            ("example.zip", FileKind::Recognized(FileFormat::Pdf)),
            ("example.xlsm", FileKind::Recognized(FileFormat::Jar)),
            ("example.pdf.exe", FileKind::Exe64),
            ("example.png.cmd", FileKind::Recognized(FileFormat::Script)),
        ] {
            assert!(
                detect_extension_mismatch(name, kind, 4096).is_some(),
                "{name}"
            );
        }
        assert!(
            detect_extension_mismatch(
                "example.docx",
                FileKind::Recognized(FileFormat::WordZip),
                4096
            )
            .is_none()
        );
        assert!(
            detect_extension_mismatch("example.OBJ", FileKind::Recognized(FileFormat::Coff), 4096)
                .is_none()
        );
        assert!(
            detect_extension_mismatch(
                "example.lib",
                FileKind::Recognized(FileFormat::StaticLibrary),
                4096
            )
            .is_none()
        );
    }

    #[test]
    fn file_type_and_lookup_errors_require_matching_evidence() {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INVALID_NAME, ERROR_PATH_NOT_FOUND,
        };
        let mut zip = [0; 22];
        zip[..4].copy_from_slice(b"PK\x05\x06");
        let classify =
            |data: &[u8]| classify_non_mz(&mut std::io::Cursor::new(data), data, data.len() as u64);
        assert_eq!(classify(&zip), FileKind::JarZip);
        assert_eq!(classify(b"\x4C\x00\x00\x00"), FileKind::NonMz);
        assert_eq!(classify(b"MAMother bytes"), FileKind::NonMz);
        assert_eq!(
            presence_from_lookup_error(r"C:\Temp\file.exe", ERROR_ACCESS_DENIED),
            PresenceReason::AccessDenied
        );
        assert_eq!(
            presence_from_lookup_error(r"C:\Temp\file.exe", ERROR_PATH_NOT_FOUND),
            PresenceReason::FolderDeleted
        );
        assert_eq!(
            presence_from_lookup_error(r"C:\Temp\file.exe", ERROR_INVALID_NAME),
            PresenceReason::Unreadable
        );
    }

    #[test]
    fn packing_requires_corroborating_structure() {
        let raw_start = 512usize;
        let raw_size = 8192usize;
        let mut pe = vec![0u8; raw_start + raw_size + 131_072];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
        pe[0x98..0x9A].copy_from_slice(&0x10Bu16.to_le_bytes());
        let section = 0x98 + 0xE0;
        pe[section..section + 5].copy_from_slice(b".text");
        pe[section + 8..section + 12].copy_from_slice(&(raw_size as u32).to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        pe[section + 20..section + 24].copy_from_slice(&(raw_start as u32).to_le_bytes());
        pe[section + 36..section + 40].copy_from_slice(&0xA000_0000u32.to_le_bytes());

        let report = analyze_pe_packing_bytes(&pe).unwrap();
        assert!(!report.is_packed);
        assert!(
            report
                .reasons
                .iter()
                .any(|reason| reason.starts_with("Low-entropy overlay"))
        );

        pe[section..section + 5].copy_from_slice(b"UPX1\0");
        assert_eq!(
            analyze_pe_packing_bytes(&pe)
                .unwrap()
                .verdict_short
                .as_deref(),
            Some("UPX")
        );

        pe[section..section + 5].copy_from_slice(b".text");
        for (i, byte) in pe[raw_start..raw_start + raw_size].iter_mut().enumerate() {
            *byte = i as u8;
        }
        assert!(analyze_pe_packing_bytes(&pe).unwrap().is_packed);
        assert!(analyze_pe_packing_bytes(&pe[..raw_start + raw_size - 1]).is_none());
    }

    #[test]
    fn known_hashes_entropy_and_real_dll_with_archive_extension() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("inspection-{unique}.rar"));
        let name = path.to_str().unwrap();
        File::create_new(&path).unwrap();
        let empty = inspect_file_header(name);
        fs::write(&path, b"abc").unwrap();
        let abc = inspect_file_header(name);
        let capped =
            crate::file_io::with_file_snapshot(&File::open(&path).unwrap(), 2, |_| ()).unwrap();
        fs::copy(r"C:\Windows\System32\kernel32.dll", &path).unwrap();
        let dll = inspect_file_header(name);
        fs::remove_file(&path).unwrap();
        assert_eq!(
            empty.sha256.as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            abc.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(compute_slice_entropy(&[0; 256]), 0.);
        assert_eq!(compute_slice_entropy(&(0..=255).collect::<Vec<u8>>()), 8.);
        assert!(capped.is_none());
        assert!(dll.kind.is_internal_dll());
        let mut source = File::open(r"C:\Windows\System32\kernel32.dll").unwrap();
        let size = source.metadata().unwrap().len();
        let mut header = [0; 4096];
        source.read_exact(&mut header).unwrap();
        assert_eq!(
            (dll.entropy, dll.sha256),
            compute_entropy_and_sha256(&mut source, &header, size)
        );
        assert!(dll.extension_mismatch.is_some());
        assert!(inspect_file_header(name).extension_mismatch.is_none());
    }

    #[test]
    fn test_real_windows_pe_sha256_and_extension_mismatch() {
        let cat_ctx = CatalogContext::new();

        let k32 = r"C:\Windows\System32\kernel32.dll";
        let hdr = inspect_file_header(k32);
        assert!(hdr.exists && hdr.is_mz && hdr.kind.is_internal_dll());
        assert_eq!(hdr.sha256.as_ref().map(|s| s.len()), Some(64));
        assert!(hdr.extension_mismatch.is_none());
        let sig = verify_signature(k32, &cat_ctx);
        assert_eq!(sig.status, SignatureStatus::Signed);
        assert!(sig.thumbprint_sha1.is_some());
        assert!(cat_ctx.verify_catalog(&to_wide(k32)).unwrap().is_some());
        assert!(
            cat_ctx
                .verify_catalog(&to_wide(r"C:\Windows\System32\no_such_binary_99999.exe"))
                .is_err()
        );

        assert_eq!(
            detect_extension_mismatch(r"C:\Temp\cat.png", FileKind::Dll64, 10240),
            Some("Real DLL disguised as .png".to_string())
        );
        assert_eq!(
            detect_extension_mismatch(r"C:\Temp\fake.dll", FileKind::NonMz, 512),
            Some("Not PE inside (.dll)".to_string())
        );

        let missing_file = inspect_file_header(r"C:\Windows\System32\no_such_binary_99999.exe");
        assert_eq!(missing_file.presence, PresenceReason::FileDeleted);

        let missing_folder =
            inspect_file_header(r"C:\Windows\NoSuchFolder99999\no_such_binary.exe");
        assert_eq!(missing_folder.presence, PresenceReason::FolderDeleted);

        let unmounted = inspect_file_header_ex(r"\Device\HarddiskVolume99\cheat.exe", true);
        assert_eq!(unmounted.presence, PresenceReason::UnmountedDrive);
        assert_eq!(unmounted.kind, FileKind::Unknown);
    }
}
