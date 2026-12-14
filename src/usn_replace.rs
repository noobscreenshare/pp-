use chrono::{DateTime, Local, TimeZone, Utc};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
pub const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const USN_REASON_NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
pub const USN_REASON_NAMED_DATA_EXTEND: u32 = 0x0000_0020;
pub const USN_REASON_NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const USN_REASON_EA_CHANGE: u32 = 0x0000_0400;
pub const USN_REASON_SECURITY_CHANGE: u32 = 0x0000_0800;
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const USN_REASON_INDEXABLE_CHANGE: u32 = 0x0000_4000;
pub const USN_REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const USN_REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
pub const USN_REASON_COMPRESSION_CHANGE: u32 = 0x0002_0000;
pub const USN_REASON_ENCRYPTION_CHANGE: u32 = 0x0004_0000;
pub const USN_REASON_OBJECT_ID_CHANGE: u32 = 0x0008_0000;
pub const USN_REASON_REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
pub const USN_REASON_STREAM_CHANGE: u32 = 0x0020_0000;
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i64 = 10_000_000;
const MAX_PATTERN_SPAN_TICKS: i64 = 10 * TICKS_PER_SECOND;
const FRESH_CREATE_GUARD_TICKS: i64 = 15 * TICKS_PER_SECOND;

const EXECUTABLE_OR_SCRIPT_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".jar", ".sys", ".asi", ".bat", ".cmd", ".ps1", ".vbs", ".py", ".pyd", ".scr",
    ".cpl", ".msi", ".ocx", ".com", ".efi", ".hta",
];

pub fn has_executable_or_script_extension(name_lower: &str) -> bool {
    EXECUTABLE_OR_SCRIPT_EXTENSIONS
        .iter()
        .any(|ext| name_lower.ends_with(ext))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReplaceType {
    Explorer,
    Copy,
    Type,
    Delete,
    Build,
}

impl ReplaceType {
    pub fn needs_review(self) -> bool {
        matches!(self, Self::Explorer | Self::Copy | Self::Type)
    }

    pub fn explanation(self) -> &'static str {
        match self {
            Self::Explorer => {
                "A different file ID moved into the deleted file’s path. The journal does not identify the application."
            }
            Self::Copy => {
                "The same file ID was overwritten and its metadata changed. This pattern is consistent with copying."
            }
            Self::Type => {
                "The file was truncated and written again. Ordinary applications can also produce this pattern."
            }
            Self::Delete => {
                "The journal records a deletion. This alone does not establish a replacement."
            }
            Self::Build => {
                "Likely Cargo build. The file ID chain and dependency updates match a build. Historical contents are unknown."
            }
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ReplaceType::Explorer => "Move",
            ReplaceType::Build => "Build",
            ReplaceType::Copy => "Copy",
            ReplaceType::Type => "Type",
            ReplaceType::Delete => "Delete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsnTimeWindow {
    SinceBoot,
    FullJournal,
}

fn in_period(timestamp: i64, cutoff: i64) -> bool {
    timestamp >= cutoff
}

impl UsnTimeWindow {
    pub fn label(&self) -> &'static str {
        match self {
            UsnTimeWindow::SinceBoot => "Since Boot",
            UsnTimeWindow::FullJournal => "Full Journal",
        }
    }

    pub fn cutoff_filetime(&self) -> i64 {
        match self {
            UsnTimeWindow::SinceBoot => system_boot_filetime(),
            UsnTimeWindow::FullJournal => 0,
        }
    }
}

#[cfg(windows)]
pub fn system_boot_filetime() -> i64 {
    use std::sync::OnceLock;
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    static BOOT_TIME: OnceLock<i64> = OnceLock::new();
    *BOOT_TIME.get_or_init(|| {
        let uptime_ms = unsafe { GetTickCount64() } as i64;
        (Utc::now().timestamp_millis() - uptime_ms) * 10_000 + FILETIME_UNIX_EPOCH
    })
}

#[cfg(not(windows))]
pub fn system_boot_filetime() -> i64 {
    0
}

pub fn system_boot_time_str() -> String {
    format_filetime(system_boot_filetime())
}

#[derive(Debug, Clone, Copy)]
pub struct UsnStep {
    pub usn: i64,
    pub timestamp_ft: i64,
    pub reason: u32,
    pub file_ref: u64,
    pub parent_ref: u64,
}

#[cfg(any(windows, test))]
struct JournalRecord<'a> {
    step: UsnStep,
    is_directory: bool,
    name_bytes: &'a [u8],
}

#[cfg(any(windows, test))]
impl JournalRecord<'_> {
    fn read_name(&self, out: &mut String) {
        out.clear();
        let pairs = self.name_bytes.as_chunks::<2>().0;
        out.reserve(pairs.len());
        let chars = pairs.iter().copied().map(u16::from_le_bytes);
        out.extend(char::decode_utf16(chars).map(|ch| ch.unwrap_or('\u{FFFD}')));
    }

    fn name(&self) -> String {
        let mut out = String::new();
        self.read_name(&mut out);
        out
    }

    fn matches_name(&self, target_lower: &str) -> bool {
        for (index, &[low, high]) in self.name_bytes.as_chunks::<2>().0.iter().enumerate() {
            if high != 0 || !low.is_ascii() {
                return self.name().to_lowercase() == target_lower;
            }
            if target_lower.as_bytes().get(index) != Some(&low.to_ascii_lowercase()) {
                return false;
            }
        }
        target_lower.len() == self.name_bytes.len() / 2
    }

    fn read_names(&self, name: &mut String, lower: &mut String) {
        self.read_name(name);
        if name.is_ascii() {
            lower.clear();
            lower.push_str(name);
            lower.make_ascii_lowercase();
        } else {
            *lower = name.to_lowercase();
        }
    }
}

#[cfg(any(windows, test))]
fn journal_records(
    mut data: &[u8],
) -> impl Iterator<Item = Result<JournalRecord<'_>, &'static str>> {
    std::iter::from_fn(move || {
        loop {
            if data.is_empty() {
                return None;
            }
            let length = data
                .get(..4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()) as usize);
            let Some((raw, rest)) = length
                .filter(|&len| len >= 8)
                .and_then(|len| data.split_at_checked(len))
            else {
                data = &[];
                return Some(Err("Invalid USN record length."));
            };
            data = rest;
            let version = u16::from_le_bytes(raw[4..6].try_into().unwrap());
            let shift = match version {
                2 => 0,
                3 => 16,
                _ => continue,
            };
            let header_len = 60 + shift;
            if raw.len() < header_len {
                return Some(Err("Truncated USN record header."));
            }
            if version == 3 && (raw[16..24] != [0; 8] || raw[32..40] != [0; 8]) {
                continue;
            }
            let num = |offset| i64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
            let field = |offset| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
            let short =
                |offset| u16::from_le_bytes(raw[offset..offset + 2].try_into().unwrap()) as usize;
            let name_len = short(56 + shift);
            let name_offset = short(58 + shift);
            if name_offset < header_len || name_len < 2 || !name_len.is_multiple_of(2) {
                return Some(Err("Invalid USN file name bounds."));
            }
            let Some(name_bytes) = raw.get(name_offset..name_offset + name_len) else {
                return Some(Err("Truncated USN file name."));
            };
            return Some(Ok(JournalRecord {
                step: UsnStep {
                    file_ref: num(8) as u64,
                    parent_ref: num(16 + shift / 2) as u64,
                    usn: num(24 + shift),
                    timestamp_ft: num(32 + shift),
                    reason: field(40 + shift),
                },
                is_directory: field(52 + shift) & 0x10 != 0,
                name_bytes,
            }));
        }
    })
}

#[derive(Debug, Clone)]
pub struct ReplacementFinding {
    pub drive: char,
    pub file_name: String,
    pub file_name_lower: String,
    pub parent_ref: u64,
    pub full_path: Option<String>,
    pub event_path: Option<String>,
    pub full_path_lower: Option<String>,
    pub replace_type: ReplaceType,
    pub timestamp_ft: i64,
    pub timestamp_str: String,
    pub usn: i64,
    pub occurrence_count: usize,
    pub earlier: Vec<ReplacementFinding>,
    pub before_file_ref: Option<u64>,
    pub after_file_ref: u64,
    pub source_parent_ref: Option<u64>,
    pub source_folder: Option<String>,
    pub steps: Vec<UsnStep>,
    pub rename_origin: Option<(i64, String)>,
}

impl ReplacementFinding {
    pub fn step_name(&self, step: &UsnStep) -> &str {
        self.rename_origin
            .as_ref()
            .filter(|(usn, _)| *usn == step.usn)
            .map_or(&self.file_name, |(_, name)| name)
    }

    pub fn details(&self) -> String {
        format_steps_details(
            &self.file_name,
            &self.steps,
            self.rename_origin
                .as_ref()
                .map(|(usn, name)| (*usn, name.as_str())),
        )
    }

    fn add_occurrence(&mut self, mut other: Self) {
        if (other.timestamp_ft, other.usn) > (self.timestamp_ft, self.usn) {
            std::mem::swap(self, &mut other);
            self.earlier = std::mem::take(&mut other.earlier);
            other.occurrence_count = 1;
        }
        self.earlier.push(other);
        self.occurrence_count = 1 + self.earlier.len();
    }

    pub fn format_event(&self) -> String {
        let path = self.event_path.as_ref().map_or_else(
            || self.display_location(),
            |at| format!("{at}\nCurrent path: {}", self.display_location()),
        );
        let mut text = format!(
            "USN event: {}\nPath: {path}\nTime: {}\n",
            self.replace_type.as_str(),
            self.timestamp_str
        );
        if let Some(old) = self
            .before_file_ref
            .filter(|&old| old != self.after_file_ref)
        {
            text.push_str(&format!("Before FileID: 0x{old:X}\n"));
        }
        text.push_str(&format!(
            "Event FileID: 0x{:X}\n{}\n",
            self.after_file_ref,
            self.replace_type.explanation()
        ));
        if let Some(from) = &self.source_folder {
            text.push_str(&format!("Moved from folder: {from}\n"));
        }
        text.push_str(&self.details());
        text
    }

    pub fn display_location(&self) -> String {
        match &self.full_path {
            Some(fp) => fp.clone(),
            None => format!("{}:\\<unresolved>\\{}", self.drive, self.file_name),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UsnFileActivity {
    pub last_timestamp_ft: i64,
    pub last_sequence: usize,
    pub last_timestamp_str: String,
    pub last_action: String,
    pub renamed_from: Option<String>,
    pub action_count: usize,
    pub rename_count: usize,
    pub was_deleted: bool,
    pub was_browser_download: bool,
    pub extension_changed: bool,
    pub had_executable_name: bool,
}

#[derive(Default)]
pub struct UsnActivityReport {
    pub by_full_path: HashMap<String, UsnFileActivity>,
    pub by_drive: HashMap<u8, Result<(), String>>,
}

#[derive(Default)]
struct ActivityCounter {
    action_count: usize,
    rename_count: usize,
    seen_change_flags: u32,
    was_deleted: bool,
    last_timestamp_ft: i64,
    last_action: &'static str,
    last_sequence: usize,
}

impl UsnFileActivity {
    fn merge_path(&mut self, mut other: Self) {
        if (other.last_timestamp_ft, other.last_sequence)
            > (self.last_timestamp_ft, self.last_sequence)
        {
            std::mem::swap(self, &mut other);
        }
        self.action_count += other.action_count;
        self.rename_count += other.rename_count;
        self.was_deleted |= other.was_deleted;
        self.was_browser_download |= other.was_browser_download;
        self.extension_changed |= other.extension_changed;
        self.had_executable_name |= other.had_executable_name;
    }
}

impl ActivityCounter {
    fn record(&mut self, timestamp: i64, reason: u32, renamed: bool, sequence: usize) {
        let changes =
            reason & !(USN_REASON_CLOSE | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME);
        let new_changes = changes & !self.seen_change_flags;
        if changes != 0 && self.seen_change_flags == 0 {
            self.action_count += 1;
        }
        self.seen_change_flags |= changes;
        if renamed {
            self.action_count += 1;
            self.rename_count += 1;
        }
        if changes & USN_REASON_FILE_DELETE != 0 {
            self.was_deleted = true;
        }
        if (new_changes != 0 || renamed) && timestamp >= self.last_timestamp_ft {
            self.last_timestamp_ft = timestamp;
            self.last_sequence = sequence;
            self.last_action = if new_changes & USN_REASON_FILE_DELETE != 0 {
                "Deleted"
            } else if renamed {
                "Renamed"
            } else if new_changes & USN_REASON_FILE_CREATE != 0 {
                "Created"
            } else {
                "Modified"
            };
        }
        if reason & USN_REASON_CLOSE != 0 {
            self.seen_change_flags = 0;
        }
    }
}

#[derive(Debug, Clone)]
pub struct UsnScanOptions {
    pub window: UsnTimeWindow,
    pub strict_matching: bool,
    pub include_deletes: bool,
    pub dump_paths_lower: std::sync::Arc<HashSet<String>>,
    pub confirmed_binary_paths_lower: std::sync::Arc<HashSet<String>>,
    pub confirmed_routine_paths_lower: std::sync::Arc<HashSet<String>>,
    pub cargo_metadata_paths: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct UsnScanReport {
    pub window: UsnTimeWindow,
    pub findings: Vec<ReplacementFinding>,
    pub by_full_path: HashMap<String, Vec<usize>>,
    pub drives_scanned: Vec<char>,
    pub drive_errors: Vec<String>,
    pub total_usn_records: usize,
    pub elapsed_ms: u128,
}

impl UsnScanReport {
    pub fn empty(window: UsnTimeWindow) -> Self {
        Self {
            window,
            findings: Vec::new(),
            by_full_path: HashMap::new(),
            drives_scanned: Vec::new(),
            drive_errors: Vec::new(),
            total_usn_records: 0,
            elapsed_ms: 0,
        }
    }

    pub fn matches_scanned_path(&self, path_lower: &str) -> Vec<ReplaceType> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        if let Some(indices) = self.by_full_path.get(path_lower) {
            for &idx in indices {
                if let Some(f) = self.findings.get(idx) {
                    if f.replace_type != ReplaceType::Build && seen.insert(f.replace_type) {
                        out.push(f.replace_type);
                    }
                }
            }
        }

        out
    }

    pub fn format_export(&self, include: impl Fn(ReplaceType) -> bool) -> String {
        let mut out = format!(
            "USN period: {}\nJournal patterns describe filesystem activity. Historical contents and the originating process are unknown.\n",
            self.window.label()
        );
        for error in &self.drive_errors {
            out.push_str(&format!("{error}\n"));
        }
        for f in self
            .findings
            .iter()
            .filter(|finding| include(finding.replace_type))
        {
            out.push_str(&format!("\nOccurrences: {}\n", f.occurrence_count));
            for event in std::iter::once(f).chain(&f.earlier) {
                out.push_str(&event.format_event());
                out.push_str("\n\n");
            }
        }
        out
    }
}

fn has_replacement_evidence(
    finding: &ReplacementFinding,
    strict: bool,
    confirmed_binary_paths: &HashSet<String>,
) -> bool {
    if !strict || finding.replace_type != ReplaceType::Type {
        return true;
    }
    finding.full_path_lower.as_ref().is_some_and(|path| {
        has_executable_or_script_extension(&finding.file_name_lower)
            || confirmed_binary_paths.contains(path)
    })
}

pub fn format_filetime(ft: i64) -> String {
    if ft <= FILETIME_UNIX_EPOCH {
        return "Unknown".to_string();
    }
    let rel = ft - FILETIME_UNIX_EPOCH;
    let secs = rel / TICKS_PER_SECOND;
    let nanos = ((rel % TICKS_PER_SECOND) * 100) as u32;
    if let Some(utc) = DateTime::from_timestamp(secs, nanos) {
        let local: DateTime<Local> = Local.from_utc_datetime(&utc.naive_utc());
        return local.format("%d/%m/%Y %H:%M:%S").to_string();
    }
    "Unknown".to_string()
}

pub fn format_reason_flags(reason: u32) -> String {
    const FLAGS: &[(u32, &str)] = &[
        (USN_REASON_DATA_OVERWRITE, "Data overwrite"),
        (USN_REASON_DATA_EXTEND, "Data extend"),
        (USN_REASON_DATA_TRUNCATION, "Data truncation"),
        (USN_REASON_NAMED_DATA_OVERWRITE, "Named data overwrite"),
        (USN_REASON_NAMED_DATA_EXTEND, "Named data extend"),
        (USN_REASON_NAMED_DATA_TRUNCATION, "Named data truncation"),
        (USN_REASON_FILE_CREATE, "File create"),
        (USN_REASON_FILE_DELETE, "File delete"),
        (USN_REASON_EA_CHANGE, "Extended attribute change"),
        (USN_REASON_SECURITY_CHANGE, "Security change"),
        (USN_REASON_RENAME_OLD_NAME, "Rename: old name"),
        (USN_REASON_RENAME_NEW_NAME, "Rename: new name"),
        (USN_REASON_INDEXABLE_CHANGE, "Indexable change"),
        (USN_REASON_BASIC_INFO_CHANGE, "Basic info change"),
        (USN_REASON_HARD_LINK_CHANGE, "Hard link change"),
        (USN_REASON_COMPRESSION_CHANGE, "Compression change"),
        (USN_REASON_ENCRYPTION_CHANGE, "Encryption change"),
        (USN_REASON_OBJECT_ID_CHANGE, "Object ID change"),
        (USN_REASON_REPARSE_POINT_CHANGE, "Reparse point change"),
        (USN_REASON_STREAM_CHANGE, "Stream change"),
        (USN_REASON_CLOSE, "Close"),
    ];

    let mut parts = Vec::new();
    for &(bit, name) in FLAGS {
        if (reason & bit) != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        format!("0x{reason:08X}")
    } else {
        parts.join(" | ")
    }
}

fn format_steps_details(
    name: &str,
    steps: &[UsnStep],
    rename_origin: Option<(i64, &str)>,
) -> String {
    let mut s = String::new();
    for st in steps {
        s.push_str(&format!(
            "USN: {} | FileID: 0x{:X} | ParentID: 0x{:X}\nname: {}\ntime: {}\nreason: {}\n",
            st.usn,
            st.file_ref,
            st.parent_ref,
            rename_origin
                .filter(|(usn, _)| *usn == st.usn)
                .map_or(name, |(_, old_name)| old_name),
            format_filetime(st.timestamp_ft),
            format_reason_flags(st.reason)
        ));
    }
    s
}

fn was_freshly_created(
    events: &[UsnStep],
    up_to_idx: usize,
    target_file_ref: u64,
    truncation_ts: i64,
) -> bool {
    if target_file_ref == 0 {
        return false;
    }
    for ev in events[..=up_to_idx].iter().rev() {
        if (truncation_ts - ev.timestamp_ft) > FRESH_CREATE_GUARD_TICKS {
            break;
        }
        if ev.file_ref == target_file_ref && (ev.reason & USN_REASON_FILE_CREATE) != 0 {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct ReplacementJournal {
    per_name: HashMap<String, (String, Vec<UsnStep>)>,
    pending_renames: HashMap<u64, (UsnStep, String)>,
    rename_origins: HashMap<i64, (UsnStep, String)>,
    dependency_writes: HashMap<(u64, String), Vec<i64>>,
}

impl ReplacementJournal {
    #[cfg(test)]
    fn record(&mut self, names: &HashSet<&str>, name: String, event: UsnStep) {
        self.record_named(names, &name, &name.to_lowercase(), event);
    }

    fn record_named(&mut self, names: &HashSet<&str>, name: &str, lower: &str, event: UsnStep) {
        let is_target = names.contains(lower);
        if let Some(stem) = lower.strip_suffix(".d")
            && event.reason
                & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_RENAME_NEW_NAME)
                != 0
        {
            let metadata = format!("lib{stem}.rmeta");
            if names.contains(metadata.as_str()) {
                self.dependency_writes
                    .entry((event.parent_ref, metadata))
                    .or_default()
                    .push(event.timestamp_ft);
            }
        }
        if event.reason & USN_REASON_FILE_DELETE != 0 {
            self.pending_renames.remove(&event.file_ref);
        } else if event.reason & USN_REASON_RENAME_NEW_NAME != 0 {
            if let Some(origin) = self.pending_renames.remove(&event.file_ref)
                && is_target
                && within_pattern_window(&origin.0, &event)
            {
                self.rename_origins.insert(event.usn, origin);
            }
        } else if event.reason & USN_REASON_RENAME_OLD_NAME != 0 {
            self.pending_renames
                .insert(event.file_ref, (event, name.to_owned()));
        }
        if is_target {
            if let Some((_, records)) = self.per_name.get_mut(lower) {
                records.push(event);
            } else {
                self.per_name
                    .insert(lower.to_owned(), (name.to_owned(), vec![event]));
            }
        }
    }

    fn older_build(&self, event: &ReplacementFinding, next_id: Option<u64>) -> bool {
        next_id == Some(event.after_file_ref)
            && self
                .dependency_writes
                .get(&(event.parent_ref, event.file_name_lower.clone()))
                .is_some_and(|times| {
                    times
                        .iter()
                        .any(|t| t.abs_diff(event.timestamp_ft) <= 30 * TICKS_PER_SECOND as u64)
                })
    }

    fn detect(&self, drive: char, strict: bool, include_deletes: bool) -> Vec<ReplacementFinding> {
        let mut findings = Vec::new();
        for (name, events) in self.per_name.values() {
            detect_patterns_for_file(
                drive,
                name,
                events,
                &self.rename_origins,
                strict,
                include_deletes,
                &mut findings,
            );
        }
        findings
    }
}

fn detect_patterns_for_file(
    drive: char,
    display_name: &str,
    events: &[UsnStep],
    rename_origins: &HashMap<i64, (UsnStep, String)>,
    strict: bool,
    include_deletes: bool,
    out: &mut Vec<ReplacementFinding>,
) {
    let mut by_file_ref: HashMap<u64, Vec<UsnStep>> = HashMap::new();
    let mut deleted_by_parent = HashMap::<u64, UsnStep>::new();
    let mut deleted_file_refs = HashSet::new();

    for &event in events {
        if event.reason & USN_REASON_FILE_DELETE != 0 {
            if deleted_file_refs.insert(event.file_ref) {
                deleted_by_parent.insert(event.parent_ref, event);
                if include_deletes {
                    out.push(replacement_finding(
                        drive,
                        display_name,
                        ReplaceType::Delete,
                        event.file_ref,
                        std::slice::from_ref(&event),
                    ));
                }
            }
        } else if event.reason & USN_REASON_RENAME_NEW_NAME != 0 {
            if let Some(deleted) = deleted_by_parent.remove(&event.parent_ref)
                && let Some((origin, old_name)) = rename_origins.get(&event.usn)
                && deleted.file_ref != event.file_ref
                && (!strict || origin.parent_ref != event.parent_ref)
                && within_pattern_window(&deleted, &event)
            {
                let mut steps = [deleted, *origin, event];
                steps.sort_unstable_by_key(|step| step.usn);
                let mut finding = replacement_finding(
                    drive,
                    display_name,
                    ReplaceType::Explorer,
                    deleted.file_ref,
                    &steps,
                );
                finding.source_parent_ref = Some(origin.parent_ref);
                finding.rename_origin = Some((origin.usn, old_name.clone()));
                out.push(finding);
            }
        } else if event.reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_FILE_CREATE)
            == USN_REASON_FILE_CREATE
        {
            deleted_by_parent.remove(&event.parent_ref);
        }

        if event.reason
            & (USN_REASON_FILE_CREATE
                | USN_REASON_DATA_TRUNCATION
                | USN_REASON_DATA_EXTEND
                | USN_REASON_DATA_OVERWRITE
                | USN_REASON_RENAME_OLD_NAME
                | USN_REASON_RENAME_NEW_NAME
                | USN_REASON_FILE_DELETE)
            != 0
        {
            by_file_ref.entry(event.file_ref).or_default().push(event);
        }
    }

    for records in by_file_ref.values() {
        detect_write_patterns(drive, display_name, records, strict, out);
    }
}

fn detect_write_patterns(
    drive: char,
    name: &str,
    events: &[UsnStep],
    strict: bool,
    out: &mut Vec<ReplacementFinding>,
) {
    const COPY_A: [u32; 5] = [
        USN_REASON_DATA_TRUNCATION | USN_REASON_SECURITY_CHANGE,
        USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_SECURITY_CHANGE,
        USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_SECURITY_CHANGE,
        USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_SECURITY_CHANGE
            | USN_REASON_BASIC_INFO_CHANGE,
        USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_SECURITY_CHANGE
            | USN_REASON_BASIC_INFO_CHANGE
            | USN_REASON_CLOSE,
    ];
    const COPY_B: [u32; 5] = [
        USN_REASON_DATA_TRUNCATION,
        USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
        USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
        USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_BASIC_INFO_CHANGE,
        USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_BASIC_INFO_CHANGE
            | USN_REASON_CLOSE,
    ];
    const COPY_SHORT: [u32; 4] = [
        USN_REASON_DATA_TRUNCATION,
        USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_TRUNCATION,
        USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_TRUNCATION | USN_REASON_BASIC_INFO_CHANGE,
        USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_BASIC_INFO_CHANGE
            | USN_REASON_CLOSE,
    ];

    const TYPE_FLAGS: [[u32; 2]; 3] = [
        [
            USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
            USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_CLOSE,
        ],
        [
            USN_REASON_DATA_TRUNCATION,
            USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
        ],
        [
            USN_REASON_DATA_TRUNCATION,
            USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_CLOSE,
        ],
    ];

    let copy_patterns: [&[u32]; 3] = [&COPY_A, &COPY_B, &COPY_SHORT];
    let mut copy_records = vec![false; events.len()];
    let matches = |index: usize, pattern: &[u32]| {
        let steps = events.get(index..index + pattern.len())?;
        let first = &steps[0];
        let last = steps.last()?;
        if !within_pattern_window(first, last)
            || !steps
                .iter()
                .zip(pattern)
                .all(|(step, &flags)| step.reason == flags && step.parent_ref == first.parent_ref)
            || (strict && was_freshly_created(events, index, first.file_ref, first.timestamp_ft))
        {
            return None;
        }
        Some(steps)
    };

    let mut index = 0;
    while index < events.len() {
        if let Some(steps) = copy_patterns
            .iter()
            .find_map(|pattern| matches(index, pattern))
        {
            copy_records[index..index + steps.len()].fill(true);
            out.push(replacement_finding(
                drive,
                name,
                ReplaceType::Copy,
                steps[0].file_ref,
                steps,
            ));
            index += steps.len();
        } else {
            index += 1;
        }
    }

    index = 0;
    while index + 1 < events.len() {
        if !copy_records[index]
            && !copy_records[index + 1]
            && let Some(mut steps) = TYPE_FLAGS
                .iter()
                .find_map(|pattern| matches(index, pattern))
        {
            let next = index + 2;
            if steps[1].reason == TYPE_FLAGS[1][1]
                && let Some(last) = events.get(next)
                && !copy_records[next]
                && last.reason == TYPE_FLAGS[0][1]
                && last.parent_ref == steps[0].parent_ref
                && within_pattern_window(&steps[0], last)
            {
                steps = &events[index..=next];
            }
            if !strict
                || steps
                    .last()
                    .is_some_and(|s| s.reason & USN_REASON_CLOSE != 0)
            {
                out.push(replacement_finding(
                    drive,
                    name,
                    ReplaceType::Type,
                    steps[0].file_ref,
                    steps,
                ));
            }
            index += steps.len();
        } else {
            index += 1;
        }
    }
}

fn within_pattern_window(first: &UsnStep, last: &UsnStep) -> bool {
    first.timestamp_ft.abs_diff(last.timestamp_ft) <= MAX_PATTERN_SPAN_TICKS as u64
}

fn replacement_finding(
    drive: char,
    name: &str,
    replace_type: ReplaceType,
    before_file_ref: u64,
    steps: &[UsnStep],
) -> ReplacementFinding {
    let last = &steps[steps.len() - 1];
    ReplacementFinding {
        drive,
        file_name: name.to_string(),
        file_name_lower: name.to_lowercase(),
        parent_ref: last.parent_ref,
        full_path: None,
        event_path: None,
        full_path_lower: None,
        replace_type,
        timestamp_ft: last.timestamp_ft,
        timestamp_str: format_filetime(last.timestamp_ft),
        usn: last.usn,
        occurrence_count: 1,
        earlier: Vec::new(),
        before_file_ref: Some(before_file_ref),
        after_file_ref: last.file_ref,
        source_parent_ref: None,
        source_folder: None,
        steps: steps.to_vec(),
        rename_origin: None,
    }
}

#[cfg(windows)]
fn resolve_parent_dir_by_id(
    h_vol: windows_sys::Win32::Foundation::HANDLE,
    parent_ref: u64,
    cache: &mut HashMap<u64, Option<String>>,
) -> Option<String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, GetFinalPathNameByHandleW, OpenFileById,
    };

    if parent_ref == 0 {
        return None;
    }
    if let Some(cached) = cache.get(&parent_ref) {
        return cached.clone();
    }

    let desc = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: parent_ref as i64,
        },
    };

    let h_dir = unsafe {
        OpenFileById(
            h_vol,
            &desc,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    };

    if h_dir == INVALID_HANDLE_VALUE || h_dir.is_null() {
        cache.insert(parent_ref, None);
        return None;
    }

    let mut buf = vec![0u16; 1024];
    let mut len =
        unsafe { GetFinalPathNameByHandleW(h_dir, buf.as_mut_ptr(), buf.len() as u32, 0) };
    if len as usize >= buf.len() && len <= 32768 {
        buf.resize(len as usize + 1, 0);
        len = unsafe { GetFinalPathNameByHandleW(h_dir, buf.as_mut_ptr(), buf.len() as u32, 0) };
    }
    unsafe {
        CloseHandle(h_dir);
    }

    let resolved = if len > 0 && (len as usize) < buf.len() {
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        let clean = raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw)
            .trim_end_matches('\\')
            .to_string();
        if clean.is_empty() { None } else { Some(clean) }
    } else {
        None
    };

    cache.insert(parent_ref, resolved.clone());
    resolved
}

#[cfg(windows)]
fn cargo_move_context(path: &str, expected_id: u64, event_time: i64) -> bool {
    use crate::{
        file_format::FileFormat,
        pe_sig::{FileKind, inspect_file_header_ex},
    };
    use std::{io::Read, os::windows::fs::MetadataExt, path::Path};

    let target = Path::new(path);
    let Some(dir) = target.parent() else {
        return false;
    };
    if !dir.ends_with("deps") || get_path_file_ref(path, false) != Some(expected_id) {
        return false;
    }
    let Some(stem) = target
        .file_stem()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("lib"))
    else {
        return false;
    };
    if !stem.rsplit_once('-').is_some_and(|(name, hash)| {
        !name.is_empty() && hash.len() == 16 && hash.bytes().all(|c| c.is_ascii_hexdigit())
    }) {
        return false;
    }
    let Ok(dep) = std::fs::File::open(dir.join(format!("{stem}.d"))) else {
        return false;
    };
    let Ok(meta) = dep.metadata() else {
        return false;
    };
    if meta.last_write_time().abs_diff(event_time as u64) > 30 * TICKS_PER_SECOND as u64 {
        return false;
    }
    let mut listing = Vec::new();
    if dep.take(256 * 1024).read_to_end(&mut listing).is_err() {
        return false;
    }
    let expected = format!("{}:", path.to_lowercase());
    if !String::from_utf8_lossy(&listing).lines().any(|line| {
        let line = line.to_lowercase();
        line.starts_with(&expected) && line.contains(".rs")
    }) {
        return false;
    }
    let current = inspect_file_header_ex(path, false);
    current.exists
        && current.ads_streams.is_empty()
        && current.zone_origin.is_none()
        && matches!(
            current.kind,
            FileKind::Recognized(FileFormat::Empty | FileFormat::RustMetadata)
        )
        && get_path_file_ref(path, false) == Some(expected_id)
}

#[cfg(windows)]
pub fn scan_usn_replacements(options: UsnScanOptions, cancel: &AtomicBool) -> UsnScanReport {
    use crate::pe_sig::to_wide;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
        GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
        USN_JOURNAL_DATA_V0,
    };

    const RELEVANT_MASK: u32 = USN_REASON_FILE_CREATE
        | USN_REASON_DATA_TRUNCATION
        | USN_REASON_DATA_OVERWRITE
        | USN_REASON_DATA_EXTEND
        | USN_REASON_FILE_DELETE
        | USN_REASON_RENAME_OLD_NAME
        | USN_REASON_RENAME_NEW_NAME;

    let started = Instant::now();
    let cutoff_ft = options.window.cutoff_filetime();

    let mut report = UsnScanReport::empty(options.window);
    let mut dedup_map: HashMap<(String, ReplaceType), usize> = HashMap::new();
    let names_by_drive = dump_names_by_drive(&options.dump_paths_lower);
    let drive_mask = unsafe { GetLogicalDrives() };

    for i in 0..26u32 {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Some(target_names) = names_by_drive.get(&(b'a' + i as u8)) else {
            continue;
        };
        let letter = (b'A' + i as u8) as char;
        if (drive_mask & (1 << i)) == 0 {
            report
                .drive_errors
                .push(format!("Drive {letter}: is unavailable."));
            continue;
        }
        let root = to_wide(&format!("{letter}:\\"));
        if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) {
            report
                .drive_errors
                .push(format!("Drive {letter}: is not a local drive."));
            continue;
        }

        let mut fs_name = [0u16; 32];
        let vol_ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if vol_ok == 0 {
            report.drive_errors.push(format!(
                "Drive {letter}: could not be inspected (Windows error {}).",
                unsafe { GetLastError() }
            ));
            continue;
        }
        let fs_len = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        if !String::from_utf16_lossy(&fs_name[..fs_len]).eq_ignore_ascii_case("NTFS") {
            report.drive_errors.push(format!(
                "Drive {letter}: uses a file system other than NTFS."
            ));
            continue;
        }

        let vol_path = to_wide(&format!(r"\\.\{letter}:"));
        let h_vol = unsafe {
            CreateFileW(
                vol_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h_vol == INVALID_HANDLE_VALUE || h_vol.is_null() {
            let err = unsafe { GetLastError() };
            report.drive_errors.push(format!(
                "Drive {letter}:\\ failed to open (Win32 error {err} — Administrator privileges required)"
            ));
            continue;
        }

        let mut journal_data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
        let mut bytes_ret: u32 = 0;
        if unsafe {
            DeviceIoControl(
                h_vol,
                FSCTL_QUERY_USN_JOURNAL,
                ptr::null(),
                0,
                &mut journal_data as *mut _ as *mut _,
                std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut bytes_ret,
                ptr::null_mut(),
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            report.drive_errors.push(format!(
                "Drive {letter}:\\ USN journal query failed (Win32 error {err})"
            ));
            unsafe {
                CloseHandle(h_vol);
            }
            continue;
        }

        report.drives_scanned.push(letter);

        let mut read_data = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: journal_data.FirstUsn,
            ReasonMask: 0xFFFF_FFFF,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_data.UsnJournalID,
        };

        let mut buffer = vec![0u8; 1024 * 1024];
        let mut raw_name = String::with_capacity(128);
        let mut raw_lower = String::with_capacity(128);
        let mut replacement_journal = ReplacementJournal::default();

        let mut data_error = None;
        let mut directory_records = HashMap::new();
        loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            bytes_ret = 0;
            let ok = unsafe {
                DeviceIoControl(
                    h_vol,
                    FSCTL_READ_USN_JOURNAL,
                    &read_data as *const _ as *const _,
                    std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    buffer.as_mut_ptr() as *mut _,
                    buffer.len() as u32,
                    &mut bytes_ret,
                    ptr::null_mut(),
                )
            };

            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_HANDLE_EOF {
                    report
                        .drive_errors
                        .push(format!("Drive {letter}:\\ USN read error {err}"));
                }
                break;
            }

            let total_bytes = bytes_ret as usize;
            if total_bytes <= 8 {
                break;
            }

            let next_usn = i64::from_le_bytes(buffer[0..8].try_into().unwrap());
            for record in journal_records(&buffer[8..total_bytes]) {
                let record = match record {
                    Ok(record) => record,
                    Err(error) => {
                        data_error.get_or_insert(error);
                        continue;
                    }
                };
                if record.step.usn >= journal_data.NextUsn {
                    break;
                }
                report.total_usn_records += 1;
                if record.is_directory {
                    record_directory(&mut directory_records, record.step, record.name());
                    continue;
                }
                if !in_period(record.step.timestamp_ft, cutoff_ft)
                    || record.step.reason & RELEVANT_MASK == 0
                {
                    continue;
                }
                record.read_names(&mut raw_name, &mut raw_lower);
                replacement_journal.record_named(target_names, &raw_name, &raw_lower, record.step);
            }

            if next_usn <= read_data.StartUsn || next_usn >= journal_data.NextUsn {
                break;
            }
            read_data.StartUsn = next_usn;
        }

        if let Some(error) = data_error {
            report.drive_errors.push(format!("Drive {letter}: {error}"));
        }
        let mut drive_findings =
            replacement_journal.detect(letter, options.strict_matching, options.include_deletes);

        let mut parent_cache: HashMap<u64, Option<String>> = HashMap::new();
        let mut routine_file_refs = HashMap::new();
        let mut previous_build_ids = HashMap::<String, u64>::new();
        drive_findings.sort_unstable_by_key(|event| std::cmp::Reverse(event.usn));
        for f in drive_findings {
            if f.timestamp_ft < cutoff_ft {
                continue;
            }
            let mut finding = f;
            let Some(step) = finding.steps.last() else {
                continue;
            };
            if let Some((full, original)) = match_event_location(
                letter,
                step,
                &finding.file_name,
                &directory_records,
                &options.dump_paths_lower,
                |id| resolve_parent_dir_by_id(h_vol, id, &mut parent_cache),
                |path| get_path_file_ref(path, false),
            ) {
                finding.event_path = original;
                let full_lower = full.to_lowercase();

                if !options.dump_paths_lower.contains(&full_lower) {
                    continue;
                }
                if matches!(finding.replace_type, ReplaceType::Copy | ReplaceType::Type)
                    && options.confirmed_routine_paths_lower.contains(&full_lower)
                    && *routine_file_refs
                        .entry(full_lower.clone())
                        .or_insert_with(|| {
                            let file_ref = get_path_file_ref(&full, false)?;
                            if crate::scanner::matches_current_routine_contents(&full, &full_lower)
                            {
                                return get_path_file_ref(&full, false)
                                    .filter(|current| *current == file_ref);
                            }
                            None
                        })
                        == Some(finding.after_file_ref)
                {
                    continue;
                }
                if finding.replace_type == ReplaceType::Explorer
                    && options.cargo_metadata_paths.contains(&full_lower)
                    && (replacement_journal
                        .older_build(&finding, previous_build_ids.remove(&full_lower))
                        || cargo_move_context(&full, finding.after_file_ref, finding.timestamp_ft))
                {
                    if let Some(old) = finding.before_file_ref {
                        previous_build_ids.insert(full_lower.clone(), old);
                    }
                    finding.replace_type = ReplaceType::Build;
                }
                finding.full_path = Some(full);
                finding.full_path_lower = Some(full_lower);
            }
            if !has_replacement_evidence(
                &finding,
                options.strict_matching,
                &options.confirmed_binary_paths_lower,
            ) {
                continue;
            }
            if options.strict_matching
                && finding.replace_type == ReplaceType::Type
                && !has_executable_or_script_extension(&finding.file_name_lower)
                && finding
                    .full_path
                    .as_deref()
                    .and_then(|path| get_path_file_ref(path, false))
                    != Some(finding.after_file_ref)
            {
                continue;
            }
            if let Some(src_pref) = finding.source_parent_ref {
                let start = finding
                    .rename_origin
                    .as_ref()
                    .map_or(finding.usn, |(usn, _)| *usn);
                finding.source_folder =
                    historical_folder(letter, src_pref, start, &directory_records, |id| {
                        resolve_parent_dir_by_id(h_vol, id, &mut parent_cache)
                    });
            }

            let key_path = finding.full_path_lower.clone().unwrap_or_else(|| {
                format!(
                    "{}:{:X}:{}",
                    finding.drive, finding.parent_ref, finding.file_name_lower
                )
            });
            let dedup_key = (key_path, finding.replace_type);

            if let Some(&existing_idx) = dedup_map.get(&dedup_key) {
                report.findings[existing_idx].add_occurrence(finding);
            } else {
                let idx = report.findings.len();
                dedup_map.insert(dedup_key, idx);
                report.findings.push(finding);
            }
        }

        unsafe {
            CloseHandle(h_vol);
        }
    }

    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse((f.timestamp_ft, f.usn)));

    for (idx, f) in report.findings.iter_mut().enumerate() {
        f.earlier
            .sort_unstable_by_key(|event| std::cmp::Reverse((event.timestamp_ft, event.usn)));
        if let Some(fp_lower) = &f.full_path_lower {
            report
                .by_full_path
                .entry(fp_lower.clone())
                .or_default()
                .push(idx);
        }
    }

    report.elapsed_ms = started.elapsed().as_millis();
    report
}

#[cfg(not(windows))]
pub fn scan_usn_replacements(options: UsnScanOptions, _cancel: &AtomicBool) -> UsnScanReport {
    UsnScanReport::empty(options.window)
}

fn has_browser_temp_download_ext(name_lower: &str) -> bool {
    name_lower.ends_with(".crdownload")
        || name_lower.ends_with(".part")
        || name_lower.ends_with(".opdownload")
        || name_lower.ends_with(".download")
}

fn file_ext_lower(name_lower: &str) -> &str {
    match name_lower.rfind('.') {
        Some(pos) if pos > 0 && pos + 1 < name_lower.len() => &name_lower[pos + 1..],
        _ => "",
    }
}

#[cfg(windows)]
type DirectoryTimeline = HashMap<u64, Vec<RawFileUsnRecord>>;

#[cfg(windows)]
fn record_directory(dirs: &mut DirectoryTimeline, step: UsnStep, name: String) {
    let events = dirs.entry(step.file_ref).or_default();
    if events
        .last()
        .is_some_and(|last| last.parent_ref == step.parent_ref && last.name == name)
    {
        return;
    }
    events.push(RawFileUsnRecord {
        usn: step.usn,
        timestamp_ft: step.timestamp_ft,
        reason: step.reason,
        file_ref: step.file_ref,
        parent_ref: step.parent_ref,
        name,
    });
}

#[cfg(windows)]
fn match_event_location(
    drive: char,
    step: &UsnStep,
    name: &str,
    dirs: &DirectoryTimeline,
    paths: &HashSet<String>,
    mut live: impl FnMut(u64) -> Option<String>,
    identity: impl Fn(&str) -> Option<u64>,
) -> Option<(String, Option<String>)> {
    let join = |folder: String| format!("{}\\{name}", folder.trim_end_matches('\\'));
    let original =
        historical_folder(drive, step.parent_ref, step.usn, dirs, &mut live).map(join)?;
    if paths.contains(&original.to_lowercase()) {
        return Some((original, None));
    }
    if let Some(now) = live(step.parent_ref).map(join)
        && paths.contains(&now.to_lowercase())
        && identity(&now) == Some(step.file_ref)
    {
        return Some((now, Some(original)));
    }
    Some((original, None))
}

#[cfg(windows)]
fn dump_names_by_drive(paths_lower: &HashSet<String>) -> HashMap<u8, HashSet<&str>> {
    let mut names_by_drive: HashMap<u8, HashSet<&str>> = HashMap::new();
    for path in paths_lower {
        let bytes = path.as_bytes();
        if bytes.len() > 3 && bytes[0].is_ascii_lowercase() && &bytes[1..3] == b":\\" {
            let (_, name) = crate::parser::split_dir_and_name(path);
            names_by_drive.entry(bytes[0]).or_default().insert(name);
        }
    }
    names_by_drive
}

#[cfg(windows)]
pub fn scan_dump_usn_activity(
    all_paths_lower: &HashSet<String>,
    window: UsnTimeWindow,
    cancel: &AtomicBool,
) -> UsnActivityReport {
    use crate::pe_sig::to_wide;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
        GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
        USN_JOURNAL_DATA_V0,
    };

    let mut report = UsnActivityReport::default();
    let names_by_drive = dump_names_by_drive(all_paths_lower);

    let cutoff_ft = window.cutoff_filetime();
    let drive_mask = unsafe { GetLogicalDrives() };

    for i in 0..26u32 {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let drive = b'a' + i as u8;
        let Some(target_names) = names_by_drive.get(&drive) else {
            continue;
        };
        if (drive_mask & (1 << i)) == 0 {
            report
                .by_drive
                .insert(drive, Err("Drive is unavailable.".to_string()));
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = to_wide(&format!("{letter}:\\"));
        if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) {
            report
                .by_drive
                .insert(drive, Err("USN requires a local NTFS volume.".to_string()));
            continue;
        }
        let mut fs_name = [0u16; 32];
        if unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        } == 0
        {
            report.by_drive.insert(
                drive,
                Err(format!(
                    "Cannot inspect volume (Windows error {}).",
                    unsafe { GetLastError() }
                )),
            );
            continue;
        }
        let fs_len = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        if !String::from_utf16_lossy(&fs_name[..fs_len]).eq_ignore_ascii_case("NTFS") {
            report.by_drive.insert(
                drive,
                Err("Volume uses a file system other than NTFS.".to_string()),
            );
            continue;
        }

        let vol_path = to_wide(&format!(r"\\.\{letter}:"));
        let h_vol = unsafe {
            CreateFileW(
                vol_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h_vol == INVALID_HANDLE_VALUE || h_vol.is_null() {
            report.by_drive.insert(
                drive,
                Err(format!(
                    "Cannot open volume for USN (Windows error {}).",
                    unsafe { GetLastError() }
                )),
            );
            continue;
        }

        let mut journal_data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
        let mut bytes_ret: u32 = 0;
        if unsafe {
            DeviceIoControl(
                h_vol,
                FSCTL_QUERY_USN_JOURNAL,
                ptr::null(),
                0,
                &mut journal_data as *mut _ as *mut _,
                std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut bytes_ret,
                ptr::null_mut(),
            )
        } == 0
        {
            report.by_drive.insert(
                drive,
                Err(format!(
                    "Cannot query USN journal (Windows error {}).",
                    unsafe { GetLastError() }
                )),
            );
            unsafe {
                CloseHandle(h_vol);
            }
            continue;
        }

        let mut read_data = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: journal_data.FirstUsn,
            ReasonMask: 0xFFFF_FFFF,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_data.UsnJournalID,
        };

        let mut buffer = vec![0u8; 1024 * 1024];
        let mut raw_name = String::with_capacity(128);
        let mut raw_lower = String::with_capacity(128);
        let mut usn_dir_map = DirectoryTimeline::new();
        let mut rename_epoch = 0u64;
        let mut compact_events: Vec<(u64, i64, u32, bool)> = Vec::with_capacity(32_768);
        let mut candidates = Vec::new();
        let mut seen_candidates = HashSet::new();
        let mut rename_locations: HashMap<u64, Vec<(u64, String)>> = HashMap::new();
        let mut browser_download_frefs: HashSet<u64> = HashSet::new();
        let mut read_result = Ok(());

        while !cancel.load(Ordering::Relaxed) {
            bytes_ret = 0;
            let ok = unsafe {
                DeviceIoControl(
                    h_vol,
                    FSCTL_READ_USN_JOURNAL,
                    &read_data as *const _ as *const _,
                    std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    buffer.as_mut_ptr() as *mut _,
                    buffer.len() as u32,
                    &mut bytes_ret,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let error = unsafe { GetLastError() };
                if error != ERROR_HANDLE_EOF {
                    read_result = Err(format!("USN read was interrupted (Windows error {error})."));
                }
                break;
            }
            let total_bytes = bytes_ret as usize;
            if total_bytes <= 8 {
                break;
            }
            let next_usn = i64::from_le_bytes(buffer[0..8].try_into().unwrap());
            for record in journal_records(&buffer[8..total_bytes]) {
                let record = match record {
                    Ok(record) => record,
                    Err(error) => {
                        if read_result.is_ok() {
                            read_result = Err(error.to_string());
                        }
                        continue;
                    }
                };
                if record.step.usn >= journal_data.NextUsn {
                    break;
                }
                let UsnStep {
                    file_ref,
                    parent_ref,
                    timestamp_ft,
                    reason,
                    ..
                } = record.step;
                if record.is_directory {
                    if reason & USN_REASON_RENAME_NEW_NAME != 0 {
                        rename_epoch += 1;
                    }
                    record_directory(&mut usn_dir_map, record.step, record.name());
                    continue;
                }
                if !in_period(timestamp_ft, cutoff_ft) || reason == 0 {
                    continue;
                }

                record.read_names(&mut raw_name, &mut raw_lower);
                if raw_lower.contains(":zone.identifier")
                    || has_browser_temp_download_ext(&raw_lower)
                {
                    browser_download_frefs.insert(file_ref);
                }
                let base_name = raw_name.split(':').next().unwrap_or(&raw_name);
                let base_lower = raw_lower.split(':').next().unwrap_or(&raw_lower);

                let mut renamed = false;
                if reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME) != 0
                    && !base_name.is_empty()
                {
                    let locations = rename_locations.entry(file_ref).or_default();
                    if locations
                        .last()
                        .is_none_or(|(parent, name)| *parent != parent_ref || name != base_name)
                    {
                        locations.push((parent_ref, base_name.to_string()));
                        renamed = reason & USN_REASON_RENAME_NEW_NAME != 0;
                    }
                }
                compact_events.push((file_ref, timestamp_ft, reason, renamed));

                if let Some(&known_name) = target_names.get(base_lower)
                    && seen_candidates.insert((file_ref, parent_ref, known_name, rename_epoch))
                {
                    candidates.push((record.step, known_name));
                }
            }

            if next_usn <= read_data.StartUsn || next_usn >= journal_data.NextUsn {
                break;
            }
            read_data.StartUsn = next_usn;
        }

        let mut parent_cache: HashMap<u64, Option<String>> = HashMap::new();
        let mut target_fref_to_paths: HashMap<u64, Vec<(String, &str)>> = HashMap::new();

        for (step, base_lower) in candidates {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Some((full, _)) = match_event_location(
                letter,
                &step,
                base_lower,
                &usn_dir_map,
                all_paths_lower,
                |id| resolve_parent_dir_by_id(h_vol, id, &mut parent_cache),
                |path| get_path_file_ref(path, false),
            ) {
                let key = full.to_lowercase();
                if all_paths_lower.contains(&key) {
                    let list = target_fref_to_paths.entry(step.file_ref).or_default();
                    if !list.iter().any(|(path, _)| path == &key) {
                        list.push((key, base_lower));
                    }
                }
            }
        }

        if !target_fref_to_paths.is_empty() && !cancel.load(Ordering::Relaxed) {
            let mut acc_map: HashMap<u64, ActivityCounter> =
                HashMap::with_capacity(target_fref_to_paths.len());

            for &id in target_fref_to_paths.keys() {
                acc_map.insert(id, ActivityCounter::default());
            }
            for (sequence, (fref, ts_ft, reason, renamed)) in compact_events.into_iter().enumerate()
            {
                if sequence % 4096 == 0 && cancel.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(counter) = acc_map.get_mut(&fref) {
                    counter.record(ts_ft, reason, renamed, sequence);
                }
            }

            for (fref, paths) in target_fref_to_paths {
                let Some(acc) = acc_map.get(&fref) else {
                    continue;
                };
                if acc.action_count == 0 {
                    continue;
                }

                let was_browser_dl = browser_download_frefs.contains(&fref);
                let name_chain = rename_locations.get(&fref);
                let had_executable_name = name_chain.is_some_and(|chain| {
                    chain
                        .iter()
                        .any(|(_, name)| has_executable_or_script_extension(&name.to_lowercase()))
                });

                for (full_lower, target_name_lower) in paths {
                    let mut renamed_from: Option<String> = None;
                    let mut extension_changed = false;
                    let target_ext = file_ext_lower(target_name_lower);

                    if let Some(chain) = name_chain {
                        if let Some(target_index) = chain
                            .iter()
                            .rposition(|(_, name)| name.to_lowercase() == target_name_lower)
                        {
                            renamed_from =
                                chain[..target_index].iter().rev().find_map(|(_, name)| {
                                    (name.to_lowercase() != target_name_lower).then(|| name.clone())
                                });
                        }
                        for (_, past) in chain {
                            let past_lower = past.to_lowercase();
                            if past_lower != target_name_lower {
                                let past_ext = file_ext_lower(&past_lower);
                                if !past_ext.is_empty()
                                    && !target_ext.is_empty()
                                    && past_ext != target_ext
                                    && !has_browser_temp_download_ext(&past_lower)
                                    && (past_ext != "tmp" && target_ext != "tmp"
                                        || had_executable_name)
                                {
                                    extension_changed = true;
                                }
                            }
                        }
                    }

                    let candidate_act = UsnFileActivity {
                        last_timestamp_ft: acc.last_timestamp_ft,
                        last_sequence: acc.last_sequence,
                        last_timestamp_str: format_filetime(acc.last_timestamp_ft),
                        last_action: acc.last_action.to_string(),
                        renamed_from,
                        action_count: acc.action_count,
                        rename_count: acc.rename_count,
                        was_deleted: acc.was_deleted,
                        was_browser_download: was_browser_dl,
                        extension_changed,
                        had_executable_name,
                    };

                    match report.by_full_path.entry(full_lower) {
                        std::collections::hash_map::Entry::Occupied(mut old) => {
                            old.get_mut().merge_path(candidate_act)
                        }
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(candidate_act);
                        }
                    }
                }
            }
        }

        unsafe {
            CloseHandle(h_vol);
        }
        report.by_drive.insert(drive, read_result);
    }

    report
}

#[cfg(not(windows))]
pub fn scan_dump_usn_activity(
    _all_paths_lower: &HashSet<String>,
    _window: UsnTimeWindow,
    _cancel: &AtomicBool,
) -> UsnActivityReport {
    UsnActivityReport::default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryAction {
    Created,
    Renamed,
    Moved,
    MovedAndRenamed,
    Overwritten,
    Modified,
    Deleted,
}

impl HistoryAction {
    pub fn label(&self) -> &'static str {
        match self {
            HistoryAction::Created => "CREATED",
            HistoryAction::Renamed => "RENAMED",
            HistoryAction::Moved => "MOVED",
            HistoryAction::MovedAndRenamed => "MOVE + RENAME",
            HistoryAction::Overwritten => "OVERWRITTEN",
            HistoryAction::Modified => "MODIFIED",
            HistoryAction::Deleted => "DELETED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileHistoryEvent {
    pub usn: i64,
    pub file_ref: u64,
    pub timestamp_str: String,
    pub action: HistoryAction,
    pub old_name: Option<String>,
    pub new_name: String,
    pub old_folder: Option<String>,
    pub new_folder: String,
    pub reasons_str: String,
}

impl FileHistoryEvent {
    pub fn event_path(&self) -> String {
        Self::join_path(&self.new_folder, &self.new_name)
    }

    pub fn previous_path(&self) -> Option<String> {
        if self.old_folder.is_none() && self.old_name.is_none() {
            return None;
        }
        Some(Self::join_path(
            self.old_folder.as_deref().unwrap_or(&self.new_folder),
            self.old_name.as_deref().unwrap_or(&self.new_name),
        ))
    }

    fn join_path(folder: &str, name: &str) -> String {
        if folder.contains("<deleted-dir") || folder.is_empty() {
            return format!("Unknown path · {name}");
        }
        format!("{}\\{name}", folder.trim_end_matches('\\'))
    }

    pub fn name_transition(&self) -> String {
        match &self.old_name {
            Some(old) if !old.eq_ignore_ascii_case(&self.new_name) => {
                format!("{old}  →  {}", self.new_name)
            }
            _ => self.new_name.clone(),
        }
    }

    pub fn folder_transition(&self) -> String {
        match &self.old_folder {
            Some(old) if !old.eq_ignore_ascii_case(&self.new_folder) => {
                format!("{old}  →  {}", self.new_folder)
            }
            _ => self.new_folder.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileUsnHistory {
    pub target_path: String,
    pub window: UsnTimeWindow,
    pub primary_file_ref: Option<u64>,
    pub events: Vec<FileHistoryEvent>,
    pub names_chain: Vec<String>,
    pub folders_chain: Vec<String>,
    pub elapsed_ms: u128,
    pub error: Option<String>,
}

impl FileUsnHistory {
    pub fn format_clipboard(&self) -> String {
        let mut s = format!(
            "USN History for: {}\nPeriod: {}\n",
            self.target_path,
            self.window.label()
        );
        if !self.names_chain.is_empty() {
            s.push_str(&format!("Names chain: {}\n", self.names_chain.join(" -> ")));
        }
        if !self.folders_chain.is_empty() {
            s.push_str(&format!(
                "Folders chain: {}\n",
                self.folders_chain.join(" -> ")
            ));
        }
        s.push_str("---\n");
        for ev in &self.events {
            s.push_str(&format!(
                "[{}] {:<14} | Name: {} | Folder: {} | Reason: {} (USN {}, FileID 0x{:X})\n",
                ev.timestamp_str,
                ev.action.label(),
                ev.name_transition(),
                ev.folder_transition(),
                ev.reasons_str,
                ev.usn,
                ev.file_ref
            ));
        }
        s
    }
}

#[derive(Debug, Clone)]
struct RawFileUsnRecord {
    usn: i64,
    timestamp_ft: i64,
    reason: u32,
    file_ref: u64,
    parent_ref: u64,
    name: String,
}

#[cfg(windows)]
fn get_path_file_ref(path: &str, is_dir: bool) -> Option<u64> {
    use crate::pe_sig::to_wide;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };

    let wide = to_wide(path);
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        0
    };
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
    unsafe {
        CloseHandle(h);
    }
    if ok == 0 {
        return None;
    }

    let file_ref = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    if file_ref == 0 { None } else { Some(file_ref) }
}

#[cfg(windows)]
fn historical_folder(
    drive: char,
    mut parent: u64,
    usn: i64,
    directories: &HashMap<u64, Vec<RawFileUsnRecord>>,
    mut live: impl FnMut(u64) -> Option<String>,
) -> Option<String> {
    let mut names = Vec::new();
    let mut visited = HashSet::new();
    let base = loop {
        if parent & 0x0000_FFFF_FFFF_FFFF == 5 {
            break format!("{drive}:");
        }
        if parent == 0 || !visited.insert(parent) {
            return None;
        }
        let Some(changes) = directories.get(&parent) else {
            break live(parent)?;
        };
        let idx = changes.partition_point(|record| record.usn <= usn);
        let change = changes.get(idx.saturating_sub(1))?;
        if idx == 0 && change.reason & (USN_REASON_RENAME_NEW_NAME | USN_REASON_FILE_CREATE) != 0 {
            return None;
        }
        names.push(change.name.as_str());
        parent = change.parent_ref;
    };
    Some(names.into_iter().rev().fold(base, |mut path, name| {
        if !path.ends_with('\\') {
            path.push('\\');
        }
        path.push_str(name);
        path
    }))
}

#[cfg(test)]
fn synthesize_history_events(
    drive: char,
    raw_records: &[RawFileUsnRecord],
    folder_map: &HashMap<u64, Option<String>>,
) -> (Vec<FileHistoryEvent>, Vec<String>, Vec<String>) {
    build_history(drive, raw_records, |record| {
        folder_map.get(&record.parent_ref).cloned().flatten()
    })
}

fn build_history(
    drive: char,
    raw_records: &[RawFileUsnRecord],
    mut resolve_folder: impl FnMut(&RawFileUsnRecord) -> Option<String>,
) -> (Vec<FileHistoryEvent>, Vec<String>, Vec<String>) {
    let mut events = Vec::<FileHistoryEvent>::new();
    let mut names_chain: Vec<String> = Vec::new();
    let mut folders_chain: Vec<String> = Vec::new();

    let push_unique_chain = |chain: &mut Vec<String>, val: &str| {
        if !chain.iter().any(|x| x.eq_ignore_ascii_case(val)) {
            chain.push(val.to_string());
        }
    };

    let mut pending_rename: HashMap<u64, (String, u64, String)> = HashMap::new();
    let mut created_events = HashMap::<u64, (usize, u32)>::new();
    let mut deleted_refs = HashSet::new();

    for (idx, rec) in raw_records.iter().enumerate() {
        let folder = resolve_folder(rec)
            .unwrap_or_else(|| format!("{drive}:\\<deleted-dir 0x{:X}>", rec.parent_ref));
        push_unique_chain(&mut names_chain, &rec.name);
        push_unique_chain(&mut folders_chain, &folder);

        let r = rec.reason;
        let deleted = r & USN_REASON_FILE_DELETE != 0;
        if r & !USN_REASON_CLOSE == 0 || (deleted && !deleted_refs.insert(rec.file_ref)) {
            continue;
        }

        if !deleted
            && (r & USN_REASON_RENAME_OLD_NAME) != 0
            && (r & USN_REASON_RENAME_NEW_NAME) == 0
        {
            pending_rename.insert(rec.file_ref, (rec.name.clone(), rec.parent_ref, folder));
            continue;
        }

        if !deleted && (r & USN_REASON_RENAME_NEW_NAME) != 0 {
            if (r & USN_REASON_CLOSE) == 0 {
                if let Some(next) = raw_records.get(idx + 1) {
                    if next.file_ref == rec.file_ref
                        && (next.reason & USN_REASON_RENAME_NEW_NAME) != 0
                        && (next.reason & USN_REASON_CLOSE) != 0
                    {
                        continue;
                    }
                }
            }

            if let Some((old_name, old_pref, old_folder)) = pending_rename.remove(&rec.file_ref) {
                let name_changed = old_name != rec.name;
                let folder_changed = old_pref != rec.parent_ref;
                let action = match (folder_changed, name_changed) {
                    (true, true) => HistoryAction::MovedAndRenamed,
                    (true, false) => HistoryAction::Moved,
                    _ => HistoryAction::Renamed,
                };
                events.push(FileHistoryEvent {
                    usn: rec.usn,
                    file_ref: rec.file_ref,
                    timestamp_str: format_filetime(rec.timestamp_ft),
                    action,
                    old_name: if name_changed { Some(old_name) } else { None },
                    new_name: rec.name.clone(),
                    old_folder: if folder_changed {
                        Some(old_folder)
                    } else {
                        None
                    },
                    new_folder: folder,
                    reasons_str: format_reason_flags(r),
                });
            } else {
                events.push(FileHistoryEvent {
                    usn: rec.usn,
                    file_ref: rec.file_ref,
                    timestamp_str: format_filetime(rec.timestamp_ft),
                    action: HistoryAction::Renamed,
                    old_name: None,
                    new_name: rec.name.clone(),
                    old_folder: None,
                    new_folder: folder,
                    reasons_str: format_reason_flags(r),
                });
            }
            continue;
        }

        if (r & USN_REASON_CLOSE) == 0
            && (r & (USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE)) == 0
        {
            if let Some(next) = raw_records.get(idx + 1) {
                if next.file_ref == rec.file_ref
                    && next.timestamp_ft.abs_diff(rec.timestamp_ft) <= 2 * TICKS_PER_SECOND as u64
                    && next.reason
                        & (USN_REASON_FILE_DELETE
                            | USN_REASON_RENAME_NEW_NAME
                            | USN_REASON_RENAME_OLD_NAME)
                        == 0
                    && (next.reason & r) == r
                {
                    continue;
                }
            }
        }

        let action = if deleted {
            pending_rename.remove(&rec.file_ref);
            HistoryAction::Deleted
        } else if (r & USN_REASON_FILE_CREATE) != 0 {
            if let Some((event_index, reasons)) = created_events.get_mut(&rec.file_ref) {
                *reasons |= r;
                events[*event_index].reasons_str = format_reason_flags(*reasons);
                continue;
            }
            created_events.insert(rec.file_ref, (events.len(), r));
            HistoryAction::Created
        } else if (r & USN_REASON_DATA_TRUNCATION) != 0 || (r & USN_REASON_DATA_OVERWRITE) != 0 {
            HistoryAction::Overwritten
        } else {
            HistoryAction::Modified
        };

        events.push(FileHistoryEvent {
            usn: rec.usn,
            file_ref: rec.file_ref,
            timestamp_str: format_filetime(rec.timestamp_ft),
            action,
            old_name: None,
            new_name: rec.name.clone(),
            old_folder: None,
            new_folder: folder,
            reasons_str: format_reason_flags(r),
        });
    }

    (events, names_chain, folders_chain)
}

#[cfg(windows)]
pub fn query_file_usn_history(
    target_path: &str,
    window: UsnTimeWindow,
    cancel: &AtomicBool,
) -> FileUsnHistory {
    use crate::pe_sig::to_wide;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0,
        USN_JOURNAL_DATA_V0,
    };

    let started = Instant::now();
    let bytes = target_path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || &bytes[1..3] != b":\\" {
        return FileUsnHistory {
            target_path: target_path.to_string(),
            window,
            primary_file_ref: None,
            events: Vec::new(),
            names_chain: Vec::new(),
            folders_chain: Vec::new(),
            elapsed_ms: 0,
            error: Some("Invalid Windows drive path.".to_string()),
        };
    }

    let drive = (bytes[0] as char).to_ascii_uppercase();
    let (parent_dir, filename) = match target_path.rfind('\\') {
        Some(pos) => (&target_path[..pos], &target_path[pos + 1..]),
        None => ("", target_path),
    };
    let filename_lower = filename.to_lowercase();
    let parent_dir_clean = if parent_dir.len() == 2 && parent_dir.ends_with(':') {
        format!("{parent_dir}\\")
    } else {
        parent_dir.to_string()
    };

    let primary_file_ref = get_path_file_ref(target_path, false);
    let target_folder = parent_dir_clean.trim_end_matches('\\').to_lowercase();
    let cutoff = window.cutoff_filetime();

    let vol_path = to_wide(&format!(r"\\.\{drive}:"));
    let h_vol = unsafe {
        CreateFileW(
            vol_path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if h_vol == INVALID_HANDLE_VALUE || h_vol.is_null() {
        let err = unsafe { GetLastError() };
        return FileUsnHistory {
            target_path: target_path.to_string(),
            window,
            primary_file_ref,
            events: Vec::new(),
            names_chain: Vec::new(),
            folders_chain: Vec::new(),
            elapsed_ms: started.elapsed().as_millis(),
            error: Some(format!(
                "Cannot open \\\\.\\{drive}: (Win32 error {err} — run as Administrator to view USN history)"
            )),
        };
    }

    let mut journal_data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
    let mut bytes_ret: u32 = 0;
    if unsafe {
        DeviceIoControl(
            h_vol,
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            &mut journal_data as *mut _ as *mut _,
            std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
            &mut bytes_ret,
            ptr::null_mut(),
        )
    } == 0
    {
        let err = unsafe { GetLastError() };
        unsafe {
            CloseHandle(h_vol);
        }
        return FileUsnHistory {
            target_path: target_path.to_string(),
            window,
            primary_file_ref,
            events: Vec::new(),
            names_chain: Vec::new(),
            folders_chain: Vec::new(),
            elapsed_ms: started.elapsed().as_millis(),
            error: Some(format!(
                "USN Journal query failed on {drive}: (error {err})"
            )),
        };
    }

    let mut tracked_refs: HashSet<u64> = HashSet::new();
    if let Some(fref) = primary_file_ref {
        tracked_refs.insert(fref);
    }
    let mut discovered_mid_scan = false;
    let mut buffer = vec![0u8; 1024 * 1024];

    let mut directories = HashMap::<u64, Vec<RawFileUsnRecord>>::new();
    let mut candidates = Vec::new();
    let read_pass = |buf: &mut [u8],
                     tracked: &mut HashSet<u64>,
                     discover_by_path: bool,
                     directories: &mut HashMap<u64, Vec<RawFileUsnRecord>>,
                     candidates: &mut Vec<UsnStep>|
     -> (Vec<RawFileUsnRecord>, Option<String>) {
        let mut out = Vec::new();
        let mut read_error = None;
        let mut read_data = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: journal_data.FirstUsn,
            ReasonMask: 0xFFFF_FFFF,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_data.UsnJournalID,
        };

        while !cancel.load(Ordering::Relaxed) {
            let mut ret: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    h_vol,
                    FSCTL_READ_USN_JOURNAL,
                    &read_data as *const _ as *const _,
                    std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    buf.as_mut_ptr() as *mut _,
                    buf.len() as u32,
                    &mut ret,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_HANDLE_EOF {
                    read_error = Some(format!("Windows error {err}."));
                }
                break;
            }
            let total_bytes = ret as usize;
            if total_bytes <= 8 {
                break;
            }
            let next_usn = i64::from_le_bytes(buf[0..8].try_into().unwrap());
            for record in journal_records(&buf[8..total_bytes]) {
                let record = match record {
                    Ok(record) => record,
                    Err(error) => {
                        read_error.get_or_insert_with(|| error.to_string());
                        continue;
                    }
                };
                if record.step.usn >= journal_data.NextUsn {
                    break;
                }
                let UsnStep {
                    file_ref,
                    parent_ref,
                    usn,
                    timestamp_ft,
                    reason,
                } = record.step;
                if record.is_directory {
                    if discover_by_path {
                        record_directory(directories, record.step, record.name());
                    }
                    continue;
                }
                if !in_period(timestamp_ft, cutoff) {
                    continue;
                }
                if tracked.contains(&file_ref) {
                    out.push(RawFileUsnRecord {
                        usn,
                        timestamp_ft,
                        reason,
                        file_ref,
                        parent_ref,
                        name: record.name(),
                    });
                } else if discover_by_path && record.matches_name(&filename_lower) {
                    candidates.push(record.step);
                }
            }

            if next_usn <= read_data.StartUsn || next_usn >= journal_data.NextUsn {
                break;
            }
            read_data.StartUsn = next_usn;
        }

        (out, read_error)
    };

    let (mut raw_records, mut read_error) = read_pass(
        &mut buffer,
        &mut tracked_refs,
        true,
        &mut directories,
        &mut candidates,
    );
    let mut folder_cache = HashMap::new();
    let mut live = |id| resolve_parent_dir_by_id(h_vol, id, &mut folder_cache);
    for candidate in &candidates {
        if !tracked_refs.contains(&candidate.file_ref)
            && historical_folder(
                drive,
                candidate.parent_ref,
                candidate.usn,
                &directories,
                &mut live,
            )
            .is_some_and(|path| path.trim_end_matches('\\').to_lowercase() == target_folder)
        {
            discovered_mid_scan |= tracked_refs.insert(candidate.file_ref);
        }
    }

    if discovered_mid_scan && read_error.is_none() && !cancel.load(Ordering::Relaxed) {
        (raw_records, read_error) = read_pass(
            &mut buffer,
            &mut tracked_refs,
            false,
            &mut directories,
            &mut candidates,
        );
    }

    let (events, names_chain, folders_chain) = build_history(drive, &raw_records, |record| {
        historical_folder(
            drive,
            record.parent_ref,
            record.usn,
            &directories,
            &mut live,
        )
    });
    unsafe {
        CloseHandle(h_vol);
    }

    FileUsnHistory {
        target_path: target_path.to_string(),
        window,
        primary_file_ref: primary_file_ref
            .or_else(|| raw_records.last().map(|record| record.file_ref)),
        events,
        names_chain,
        folders_chain,
        elapsed_ms: started.elapsed().as_millis(),
        error: read_error.map(|error| format!("USN read on {drive}: was incomplete. {error}")),
    }
}

#[cfg(not(windows))]
pub fn query_file_usn_history(
    target_path: &str,
    window: UsnTimeWindow,
    _cancel: &AtomicBool,
) -> FileUsnHistory {
    FileUsnHistory {
        target_path: target_path.to_string(),
        window,
        primary_file_ref: None,
        events: Vec::new(),
        names_chain: Vec::new(),
        folders_chain: Vec::new(),
        elapsed_ms: 0,
        error: Some("USN Journal is only available on Windows.".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn nested_ancestor_rename_preserves_event_path_and_checks_identity() {
        let mut dirs = DirectoryTimeline::new();
        let event = UsnStep {
            usn: 10,
            file_ref: 99,
            parent_ref: 41,
            reason: USN_REASON_CLOSE,
            timestamp_ft: 100,
        };
        for (usn, file_ref, parent_ref, reason, name) in [
            (1, 41, 42, USN_REASON_FILE_CREATE, "Sub"),
            (20, 42, 5, USN_REASON_RENAME_OLD_NAME, "Before"),
            (21, 42, 5, USN_REASON_RENAME_NEW_NAME, "After"),
        ] {
            record_directory(
                &mut dirs,
                UsnStep {
                    usn,
                    file_ref,
                    parent_ref,
                    reason,
                    ..event
                },
                name.into(),
            );
        }
        let old = r"C:\Before\Sub\item.txt";
        let new = r"C:\After\Sub\item.txt";
        let resolve = |path: &str, id| {
            match_event_location(
                'C',
                &event,
                "item.txt",
                &dirs,
                &HashSet::from([path.to_lowercase()]),
                |_| Some(r"C:\After\Sub".into()),
                |_| id,
            )
            .unwrap()
        };
        assert_eq!(resolve(old, None), (old.into(), None));
        assert_eq!(resolve(new, Some(99)), (new.into(), Some(old.into())));
        assert_eq!(resolve(new, Some(98)), (old.into(), None));
        assert_eq!(resolve(new, None), (old.into(), None));
    }

    #[cfg(windows)]
    #[test]
    fn history_uses_parent_name_at_event_time() {
        let records = [
            (20, "Original", USN_REASON_RENAME_OLD_NAME),
            (21, "Renamed", USN_REASON_RENAME_NEW_NAME),
        ]
        .map(|(usn, name, reason)| RawFileUsnRecord {
            usn,
            name: name.into(),
            reason,
            file_ref: 42,
            parent_ref: 5,
            timestamp_ft: 100,
        });
        let directories = HashMap::from([(42, records.to_vec())]);
        let folder = |usn| historical_folder('C', 42, usn, &directories, |_| None);
        assert_eq!(folder(15).as_deref(), Some(r"C:\Original"));
        assert_eq!(folder(25).as_deref(), Some(r"C:\Renamed"));
    }

    fn detect_single_name(
        name: &str,
        steps: &[UsnStep],
        strict: bool,
        include_deletes: bool,
    ) -> Vec<ReplacementFinding> {
        let names = HashSet::from([name]);
        let mut journal = ReplacementJournal::default();
        for &step in steps {
            journal.record(&names, name.to_string(), step);
        }
        journal.detect('C', strict, include_deletes)
    }

    #[test]
    fn fast_name_comparison_agrees_with_unicode_normalization() {
        let step = UsnStep {
            usn: 1,
            timestamp_ft: 100,
            reason: 0,
            file_ref: 2,
            parent_ref: 5,
        };
        let mut raw = String::new();
        let mut lower = String::new();
        for name in [
            "File.EXE",
            "A",
            "tЭкСТ.dll",
            "İ.txt",
            "aK.txt",
            "💡.log",
            "short",
        ] {
            let bytes: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let record = JournalRecord {
                step,
                is_directory: false,
                name_bytes: &bytes,
            };
            record.read_names(&mut raw, &mut lower);
            assert_eq!(raw, name);
            assert_eq!(lower, name.to_lowercase());
            assert!(record.matches_name(&lower));
            for target in ["file.exe", "a", "tэкст.dll", "ak.txt", "shorter", ""] {
                assert_eq!(record.matches_name(target), lower == target);
            }
        }
    }

    #[test]
    fn journal_reader_skips_unsupported_records_and_checks_each_record_boundary() {
        fn record(version: u16, name_offset: usize) -> Vec<u8> {
            let shift = usize::from(version == 3) * 16;
            let size = 64 + shift;
            let mut record = vec![0; size];
            record[..4].copy_from_slice(&(size as u32).to_le_bytes());
            record[4..6].copy_from_slice(&version.to_le_bytes());
            record[8..16].copy_from_slice(&42u64.to_le_bytes());
            record[16 + shift / 2..24 + shift / 2].copy_from_slice(&7u64.to_le_bytes());
            record[32 + shift..40 + shift].copy_from_slice(&123i64.to_le_bytes());
            record[56 + shift..58 + shift].copy_from_slice(&2u16.to_le_bytes());
            record[58 + shift..60 + shift].copy_from_slice(&(name_offset as u16).to_le_bytes());
            record[60 + shift] = b'A';
            record
        }

        let mut bytes = vec![16, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes.extend(record(2, 64));
        bytes.extend(record(3, 76));
        bytes.extend(record(2, 60));
        let mut records = journal_records(&bytes);
        assert!(records.next().unwrap().is_err());
        for parsed in records {
            let parsed = parsed.unwrap();
            assert_eq!(parsed.name(), "A");
            assert_eq!(parsed.step.file_ref, 42);
            assert_eq!(parsed.step.parent_ref, 7);
            assert_eq!(parsed.step.timestamp_ft, 123);
        }
        assert_eq!(journal_records(&bytes).filter(Result::is_ok).count(), 2);
    }

    #[test]
    fn timeline_cutoff_keeps_only_records_in_selected_period() {
        let records = [90, 100, 110].map(|timestamp_ft| RawFileUsnRecord {
            usn: timestamp_ft,
            timestamp_ft,
            reason: USN_REASON_FILE_CREATE,
            file_ref: 42,
            parent_ref: 17,
            name: "test.exe".to_string(),
        });
        let mut since_boot = records.to_vec();
        since_boot.retain(|record| in_period(record.timestamp_ft, 100));
        assert_eq!(
            since_boot
                .iter()
                .map(|record| record.usn)
                .collect::<Vec<_>>(),
            [100, 110]
        );
        let mut full = records.to_vec();
        full.retain(|record| in_period(record.timestamp_ft, 0));
        assert_eq!(full.len(), 3);
    }

    #[test]
    fn relaxed_matching_does_not_combine_unrelated_file_ids() {
        let steps = [
            UsnStep {
                usn: 1,
                timestamp_ft: 100,
                reason: USN_REASON_DATA_TRUNCATION,
                file_ref: 10,
                parent_ref: 1,
            },
            UsnStep {
                usn: 2,
                timestamp_ft: 200,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
                file_ref: 20,
                parent_ref: 2,
            },
        ];
        let findings = detect_single_name("same.exe", &steps, false, false);
        assert!(findings.is_empty());
    }

    #[test]
    fn dump_names_are_limited_to_their_own_volume() {
        let paths = [
            r"c:\cache\index",
            r"d:\temp\session.log",
            r"\device\harddiskvolume9876\cache\file",
        ]
        .map(str::to_string)
        .into_iter()
        .collect();
        let names = dump_names_by_drive(&paths);
        assert_eq!(names.len(), 2);
        assert_eq!(names[&b'c'], HashSet::from(["index"]));
        assert_eq!(names[&b'd'], HashSet::from(["session.log"]));
    }

    #[test]
    fn copy_recognition_keeps_cache_names_and_separates_same_named_files() {
        let overwrite = USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_TRUNCATION;
        let basic = overwrite | USN_REASON_BASIC_INFO_CHANGE;
        let reasons = [
            (42, 17, USN_REASON_DATA_TRUNCATION),
            (84, 99, USN_REASON_DATA_EXTEND),
            (42, 17, overwrite),
            (42, 17, basic),
            (84, 99, USN_REASON_DATA_EXTEND | USN_REASON_CLOSE),
            (42, 17, basic | USN_REASON_CLOSE),
        ];
        let base = FILETIME_UNIX_EPOCH + 1_700_000_000 * TICKS_PER_SECOND;
        let events: Vec<_> = reasons
            .into_iter()
            .enumerate()
            .map(|(index, (file_ref, parent_ref, reason))| UsnStep {
                usn: index as i64,
                timestamp_ft: base + index as i64 * 100,
                reason,
                file_ref,
                parent_ref,
            })
            .collect();
        let findings = detect_single_name("index.cache", &events, true, false);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].replace_type, ReplaceType::Copy);
        assert_eq!(findings[0].after_file_ref, 42);
        assert!(has_replacement_evidence(
            &findings[0],
            true,
            &HashSet::new()
        ));
    }

    #[test]
    fn repeated_events_retain_each_id_and_both_paths_in_export() {
        let finding = |id| {
            let step = UsnStep {
                usn: id,
                timestamp_ft: 100,
                file_ref: id as u64,
                parent_ref: 8,
                reason: USN_REASON_FILE_DELETE,
            };
            let mut item = replacement_finding('C', "a", ReplaceType::Delete, id as u64, &[step]);
            item.full_path = Some(r"C:\New\a".into());
            item
        };
        let mut latest = finding(2);
        latest.add_occurrence(finding(1));
        latest.event_path = Some(r"C:\Old\a".into());
        latest.add_occurrence(finding(3));
        assert_eq!((latest.occurrence_count, latest.usn), (3, 3));
        let mut report = UsnScanReport::empty(UsnTimeWindow::FullJournal);
        report.findings.push(latest);
        let text = report.format_export(|_| true);
        assert!(text.contains(r"C:\Old\a") && text.contains(r"C:\New\a"));
        for id in 1..=3 {
            assert_eq!(text.matches(&format!("Event FileID: 0x{id:X}")).count(), 1);
        }
    }

    #[test]
    fn activity_counts_change_cycles_and_renames_without_close_duplicates() {
        let mut activity = ActivityCounter::default();
        let create = USN_REASON_FILE_CREATE;
        let write = USN_REASON_DATA_EXTEND;
        let rename = USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;
        activity.record(1, USN_REASON_CLOSE, false, 1);
        activity.record(2, create, false, 2);
        activity.record(3, create | write, false, 3);
        activity.record(4, create | write | USN_REASON_RENAME_OLD_NAME, false, 4);
        activity.record(5, create | write | rename, true, 5);
        activity.record(6, create | write | rename | USN_REASON_CLOSE, false, 6);
        assert_eq!(activity.action_count, 2);
        assert_eq!(activity.rename_count, 1);
        assert_eq!(activity.last_timestamp_ft, 5);
        assert_eq!(activity.last_action, "Renamed");

        activity.record(7, USN_REASON_FILE_DELETE | USN_REASON_CLOSE, false, 7);
        assert_eq!(activity.action_count, 3);
        assert_eq!(activity.last_action, "Deleted");
        assert!(activity.was_deleted);
    }

    #[test]
    fn delete_flags_survive_combined_rename_and_close_reasons() {
        let timestamp = FILETIME_UNIX_EPOCH + 1_700_000_000 * TICKS_PER_SECOND;
        let deleted = USN_REASON_FILE_DELETE | USN_REASON_RENAME_NEW_NAME;
        let steps = [deleted, deleted | USN_REASON_CLOSE].map(|reason| UsnStep {
            usn: i64::from(reason),
            timestamp_ft: timestamp,
            reason,
            file_ref: 42,
            parent_ref: 17,
        });
        let findings = detect_single_name("example.zip", &steps, true, true);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].replace_type, ReplaceType::Delete);

        let records = steps.map(|step| RawFileUsnRecord {
            usn: step.usn,
            timestamp_ft: step.timestamp_ft,
            reason: step.reason,
            file_ref: step.file_ref,
            parent_ref: step.parent_ref,
            name: "example.zip".to_string(),
        });
        let (history, _, _) = synthesize_history_events('C', &records, &HashMap::new());
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].action, HistoryAction::Deleted);
    }

    #[test]
    fn history_merges_repeated_create_flags_and_keeps_the_first_usn() {
        let timestamp_ft = FILETIME_UNIX_EPOCH + 1_700_000_000 * TICKS_PER_SECOND;
        let create = USN_REASON_FILE_CREATE;
        let write = USN_REASON_DATA_EXTEND;
        let records = [
            (1, create),
            (2, create | write),
            (3, create | write | USN_REASON_CLOSE),
            (4, USN_REASON_FILE_DELETE | USN_REASON_CLOSE),
        ]
        .map(|(usn, reason)| RawFileUsnRecord {
            usn,
            timestamp_ft,
            reason,
            file_ref: 42,
            parent_ref: 17,
            name: "index".to_string(),
        });
        let (history, _, _) = synthesize_history_events('C', &records, &HashMap::new());
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].action, HistoryAction::Created);
        assert_eq!(history[0].usn, 1);
        assert_eq!(
            history[0].reasons_str,
            format_reason_flags(create | write | USN_REASON_CLOSE)
        );
        assert_eq!(history[1].action, HistoryAction::Deleted);
    }

    #[test]
    fn previous_build_needs_same_parent_file_id_and_concurrent_dependency_write() {
        let names = HashSet::from(["libexample-0123456789abcdef.rmeta"]);
        let step = UsnStep {
            usn: 100,
            timestamp_ft: FILETIME_UNIX_EPOCH + 100,
            file_ref: 10,
            parent_ref: 88,
            reason: USN_REASON_RENAME_NEW_NAME,
        };
        let mut f = replacement_finding(
            'C',
            "libexample-0123456789abcdef.rmeta",
            ReplaceType::Explorer,
            9,
            &[step],
        );
        let mut journal = ReplacementJournal::default();
        assert!(!journal.older_build(&f, Some(10)));
        journal.record(
            &names,
            "example-0123456789abcdef.d".into(),
            UsnStep {
                reason: USN_REASON_DATA_EXTEND,
                file_ref: 12,
                ..step
            },
        );
        assert!(journal.older_build(&f, Some(10)));
        assert!(!journal.older_build(&f, Some(11)));
        f.parent_ref = 89;
        assert!(!journal.older_build(&f, Some(10)));
        f.parent_ref = 88;
        f.timestamp_ft += 60 * TICKS_PER_SECOND;
        assert!(!journal.older_build(&f, Some(10)));
    }

    #[test]
    fn unrelated_occupant_consumes_previous_delete() {
        let names = HashSet::from(["test.dll"]);
        let mut journal = ReplacementJournal::default();
        for (usn, file_ref, parent_ref, reason) in [
            (1, 42, 500, USN_REASON_FILE_DELETE),
            (2, 45, 500, USN_REASON_RENAME_NEW_NAME),
            (3, 54, 700, USN_REASON_RENAME_OLD_NAME),
            (4, 54, 500, USN_REASON_RENAME_NEW_NAME),
        ] {
            journal.record(
                &names,
                "test.dll".into(),
                UsnStep {
                    usn,
                    file_ref,
                    parent_ref,
                    reason,
                    timestamp_ft: FILETIME_UNIX_EPOCH + usn,
                },
            );
        }
        let findings = journal.detect('C', true, true);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].replace_type, ReplaceType::Delete);
    }

    #[test]
    fn strict_overwrite_needs_completion_and_copy_is_not_also_type() {
        let trunc = USN_REASON_DATA_TRUNCATION;
        let extend = trunc | USN_REASON_DATA_EXTEND;
        let write = extend | USN_REASON_DATA_OVERWRITE;
        let info = write | USN_REASON_BASIC_INFO_CHANGE;
        let events: Vec<_> = [
            trunc,
            extend,
            write,
            info,
            info | USN_REASON_CLOSE,
            USN_REASON_FILE_DELETE,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, reason)| UsnStep {
            usn: i as i64,
            file_ref: 55,
            parent_ref: 19,
            reason,
            timestamp_ft: FILETIME_UNIX_EPOCH + i as i64,
        })
        .collect();
        for n in 1..5 {
            assert!(detect_single_name("history.dll", &events[..n], true, true).is_empty());
        }
        let complete = detect_single_name("history.dll", &events, true, true);
        assert_eq!(complete.len(), 2);
        assert!(complete.iter().any(|f| f.replace_type == ReplaceType::Copy));
        assert!(
            complete
                .iter()
                .any(|f| f.replace_type == ReplaceType::Delete)
        );
        let mut typed = events[..3].to_vec();
        typed[2].reason = extend | USN_REASON_CLOSE;
        let out = detect_single_name("history.dll", &typed, true, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].replace_type, ReplaceType::Type);
    }

    #[test]
    #[cfg(windows)]
    fn cargo_move_checks_id_time_content_and_companion_record() {
        use std::{fs, os::windows::fs::MetadataExt};
        let root = std::env::temp_dir().join(format!("usn-cargo-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let dir = root.join("deps");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("libdemo-1234567890abcdef.rmeta");
        let dep = dir.join("demo-1234567890abcdef.d");
        fs::write(&file, b"").unwrap();
        let path = file.to_str().unwrap();
        let id = get_path_file_ref(path, false).unwrap();
        let ts = file.metadata().unwrap().last_write_time() as i64;
        assert!(!cargo_move_context(path, id, ts));
        fs::write(&dep, format!("{path}: src/main.rs\n")).unwrap();
        assert!(cargo_move_context(path, id, ts));
        assert!(!cargo_move_context(path, id + 1, ts));
        assert!(!cargo_move_context(path, id, ts - TICKS_PER_SECOND * 60));
        fs::write(&file, b"unrelated data").unwrap();
        assert!(!cargo_move_context(path, id, ts));
        fs::remove_file(&file).unwrap();
        assert!(!cargo_move_context(path, id, ts));
        fs::remove_file(dep).unwrap();
        fs::remove_dir(dir).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn test_strict_explorer_rejects_same_folder_tmp_rename_and_accepts_cross_folder_replace() {
        let base_ts = FILETIME_UNIX_EPOCH + 1_700_000_000 * TICKS_PER_SECOND;

        let genuine = vec![
            UsnStep {
                usn: 1,
                timestamp_ft: base_ts,
                reason: USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
                file_ref: 10,
                parent_ref: 500,
            },
            UsnStep {
                usn: 2,
                timestamp_ft: base_ts + 1000,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_ref: 20,
                parent_ref: 999,
            },
            UsnStep {
                usn: 3,
                timestamp_ft: base_ts + 2000,
                reason: USN_REASON_DATA_EXTEND,
                file_ref: 30,
                parent_ref: 600,
            },
            UsnStep {
                usn: 4,
                timestamp_ft: base_ts + 3000,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_ref: 20,
                parent_ref: 500,
            },
            UsnStep {
                usn: 5,
                timestamp_ft: base_ts + 4000,
                reason: USN_REASON_RENAME_NEW_NAME | USN_REASON_CLOSE,
                file_ref: 20,
                parent_ref: 500,
            },
        ];
        let names = HashSet::from(["index"]);
        let mut journal = ReplacementJournal::default();
        for (name, event) in ["index", "staging.cache", "index", "index", "index"]
            .into_iter()
            .zip(genuine)
        {
            journal.record(&names, name.to_string(), event);
        }
        let out = journal.detect('C', true, true);
        assert_eq!(out.len(), 2);
        let replacement = out
            .iter()
            .find(|f| f.replace_type == ReplaceType::Explorer)
            .unwrap();
        let deletion = out
            .iter()
            .find(|f| f.replace_type == ReplaceType::Delete)
            .unwrap();
        assert_eq!(replacement.before_file_ref, Some(10));
        assert_eq!(replacement.after_file_ref, 20);
        assert_eq!(replacement.source_parent_ref, Some(999));
        assert!(replacement.details().contains("name: staging.cache\n"));
        assert_eq!(deletion.after_file_ref, 10);

        let atomic_update = vec![
            UsnStep {
                usn: 1,
                timestamp_ft: base_ts,
                reason: USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
                file_ref: 10,
                parent_ref: 500,
            },
            UsnStep {
                usn: 2,
                timestamp_ft: base_ts + 1000,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_ref: 20,
                parent_ref: 500,
            },
            UsnStep {
                usn: 3,
                timestamp_ft: base_ts + 2000,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_ref: 20,
                parent_ref: 500,
            },
            UsnStep {
                usn: 4,
                timestamp_ft: base_ts + 3000,
                reason: USN_REASON_RENAME_NEW_NAME | USN_REASON_CLOSE,
                file_ref: 20,
                parent_ref: 500,
            },
        ];
        let out_fp = detect_single_name("app.exe", &atomic_update, true, false);
        assert_eq!(out_fp.len(), 0);
    }

    #[test]
    fn test_strict_type_rejects_freshly_created_file_and_accepts_existing_overwrite() {
        let base_ts = FILETIME_UNIX_EPOCH + 1_700_000_000 * TICKS_PER_SECOND;

        let fresh = vec![
            UsnStep {
                usn: 10,
                timestamp_ft: base_ts,
                reason: USN_REASON_FILE_CREATE,
                file_ref: 42,
                parent_ref: 100,
            },
            UsnStep {
                usn: 11,
                timestamp_ft: base_ts + 200,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
                file_ref: 42,
                parent_ref: 100,
            },
            UsnStep {
                usn: 12,
                timestamp_ft: base_ts + 400,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_CLOSE,
                file_ref: 42,
                parent_ref: 100,
            },
        ];
        let out_fresh = detect_single_name("new.exe", &fresh, true, false);
        assert_eq!(out_fresh.len(), 0);

        let existing = vec![
            UsnStep {
                usn: 21,
                timestamp_ft: base_ts + 200,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION,
                file_ref: 42,
                parent_ref: 100,
            },
            UsnStep {
                usn: 22,
                timestamp_ft: base_ts + 400,
                reason: USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION | USN_REASON_CLOSE,
                file_ref: 42,
                parent_ref: 100,
            },
        ];
        let mut out_existing = detect_single_name("settings.json", &existing, true, false);
        assert_eq!(out_existing.len(), 1);
        assert_eq!(out_existing[0].replace_type, ReplaceType::Type);

        let mut finding = out_existing.remove(0);
        let confirmed = HashSet::from([r"c:\other\settings.json".to_string()]);
        assert!(!has_replacement_evidence(&finding, true, &confirmed));
        finding.full_path_lower = Some(r"c:\cache\settings.json".to_string());
        assert!(!has_replacement_evidence(&finding, true, &confirmed));
        assert!(has_replacement_evidence(&finding, false, &confirmed));
        finding.full_path_lower = Some(r"c:\other\settings.json".to_string());
        assert!(has_replacement_evidence(&finding, true, &confirmed));
    }

    #[test]
    fn test_synthesize_full_file_rename_and_move_history() {
        let base_ts = FILETIME_UNIX_EPOCH + 1_700_000_000 * TICKS_PER_SECOND;
        let mut folders = HashMap::new();
        folders.insert(10u64, Some(r"C:\Users\Пк\Downloads".to_string()));
        folders.insert(20u64, Some(r"C:\Users\Пк\Desktop".to_string()));

        let raw = vec![
            RawFileUsnRecord {
                usn: 1,
                timestamp_ft: base_ts,
                reason: USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND | USN_REASON_CLOSE,
                file_ref: 0x999,
                parent_ref: 10,
                name: "vape_v4.exe".to_string(),
            },
            RawFileUsnRecord {
                usn: 2,
                timestamp_ft: base_ts + TICKS_PER_SECOND,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_ref: 0x999,
                parent_ref: 10,
                name: "vape_v4.exe".to_string(),
            },
            RawFileUsnRecord {
                usn: 3,
                timestamp_ft: base_ts + TICKS_PER_SECOND,
                reason: USN_REASON_RENAME_NEW_NAME | USN_REASON_CLOSE,
                file_ref: 0x999,
                parent_ref: 20,
                name: "AnyDesk.exe".to_string(),
            },
            RawFileUsnRecord {
                usn: 4,
                timestamp_ft: base_ts + 5 * TICKS_PER_SECOND,
                reason: USN_REASON_FILE_DELETE | USN_REASON_CLOSE,
                file_ref: 0x999,
                parent_ref: 20,
                name: "AnyDesk.exe".to_string(),
            },
        ];

        let (events, names_chain, folders_chain) = synthesize_history_events('C', &raw, &folders);
        assert_eq!(names_chain, vec!["vape_v4.exe", "AnyDesk.exe"]);
        assert_eq!(
            folders_chain,
            vec![r"C:\Users\Пк\Downloads", r"C:\Users\Пк\Desktop"]
        );
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].action, HistoryAction::MovedAndRenamed);
    }
}
