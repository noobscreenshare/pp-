use crate::parser::{DEFAULT_SEARCH_RESULTS_PATH, split_dir_and_name};
use crate::pe_sig::{
    FileKind, PePackingInfo, PresenceReason, SignatureStatus, open_url_in_default_browser,
};
use crate::scanner::{
    ScanConfig, ScanEvent, ScanProgress, ScannedEntry, apply_usn_matches, load_and_scan_file,
    spawn_file_history_scan, spawn_file_strings_scan, spawn_folder_scan,
    spawn_usn_activity_refresh, spawn_usn_scan, spawn_yara_rescan,
};
use crate::strings_extractor::{FileStringsReport, StringsPreset};
use crate::usn_replace::{
    FileUsnHistory, HistoryAction, ReplaceType, ReplacementFinding, UsnScanOptions, UsnScanReport,
    UsnTimeWindow, system_boot_time_str,
};
use crate::yara_engine::{CompiledYara, compile_custom_rules};
use egui::{
    Align, Color32, CornerRadius, CursorIcon, FontId, Frame, Layout, Margin, Rect, RichText, Sense,
    Stroke, StrokeKind, Vec2,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};

mod workspace;
const BG_CANVAS: Color32 = Color32::from_gray(14);
const BG_HEADER: Color32 = Color32::from_rgb(12, 12, 15);
const BG_SURFACE: Color32 = Color32::from_gray(19);
const BG_ELEVATED: Color32 = Color32::from_rgb(22, 22, 27);
const BG_ELEVATED_HOVER: Color32 = Color32::from_rgb(31, 31, 38);
const BG_INPUT_DEEP: Color32 = Color32::from_rgb(12, 12, 15);
const BG_ROW_HOVER: Color32 = Color32::from_rgb(22, 22, 27);
const BG_ROW_SELECTED: Color32 = Color32::from_gray(45);

const PURE_WHITE_FILL: Color32 = Color32::from_rgb(244, 244, 246);
const TEXT_ON_WHITE: Color32 = Color32::from_rgb(10, 10, 12);

const BORDER_SUBTLE: Color32 = Color32::from_gray(45);
const BORDER_FOCUS: Color32 = Color32::from_rgb(56, 56, 66);
const BORDER_ROW_LINE: Color32 = Color32::from_gray(33);

const TEXT_PRIMARY: Color32 = Color32::from_rgb(244, 244, 246);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(161, 161, 170);
const TEXT_MUTED: Color32 = Color32::from_gray(154);
const FILE_ENTROPY_HINT: &str = "Shannon entropy of up to the first 1 MiB, from 0 to 8 bits per byte. Compression and encryption can both produce high values.";
const TAG_CRIT_FG: Color32 = Color32::from_rgb(255, 139, 131);
const TAG_WARN_FG: Color32 = Color32::from_rgb(239, 204, 117);
const TAG_OK_FG: Color32 = Color32::from_rgb(135, 223, 180);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileFilter {
    All,
    YaraHits,
    Packed,
    Unsigned,
    Signed,
    Deleted,
    Replaced,
    NotMz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeFilter {
    Any,
    Exes,
    Dlls,
    Drivers,
    PackedPe,
    ExtensionMismatch,
    Folders,
}

impl TypeFilter {
    fn label(&self) -> &'static str {
        match self {
            TypeFilter::Any => "Any",
            TypeFilter::Exes => "EXEs",
            TypeFilter::Dlls => "DLLs",
            TypeFilter::Drivers => "Drivers",
            TypeFilter::PackedPe => "Packed / Protected",
            TypeFilter::ExtensionMismatch => "Ext Mismatch",
            TypeFilter::Folders => "Folders",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplaceFilter {
    All,
    Explorer,
    Copy,
    Type,
    Delete,
}

impl ReplaceFilter {
    fn matches(self, kind: ReplaceType) -> bool {
        matches!(
            (self, kind),
            (Self::All, _)
                | (Self::Explorer, ReplaceType::Explorer)
                | (Self::Copy, ReplaceType::Copy)
                | (Self::Type, ReplaceType::Type)
                | (Self::Delete, ReplaceType::Delete)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Path,
    Status,
    Signature,
    Kind,
    Entropy,
    Usn,
    Detections,
    LastActivity,
    Replace,
}

pub struct PathsParserApp {
    boot_time_display: String,

    filters: Vec<FileFilter>,
    deleted_usn_only: bool,
    type_filter: TypeFilter,
    ignore_folders: bool,
    clean_noise: bool,
    replace_filter: ReplaceFilter,
    search_query: String,
    yara_scan_signed: bool,

    sort_col: SortColumn,
    sort_asc: bool,

    entries: Vec<ScannedEntry>,
    seen_paths_lower: HashMap<String, usize>,
    filtered_indices: Vec<usize>,
    filter_dirty: bool,
    selected_entry: Option<usize>,
    inspector_width: f32,
    inspector_drag_anchor: Option<f32>,
    path_width: Option<f32>,
    path_drag_origin: Option<f32>,
    last_source: Option<String>,

    count_visible_total: usize,
    count_hidden_noise: usize,
    count_unsigned: usize,
    count_signed: usize,
    count_packed: usize,
    count_deleted: usize,
    count_deleted_with_usn: usize,
    count_not_mz: usize,
    count_yara: usize,
    count_replaced: usize,

    yara_modal_open: bool,
    yara_editor_text: String,
    compiled_yara: Option<Arc<CompiledYara>>,
    yara_error: Option<String>,
    yara_status_msg: Option<String>,

    usn_window: UsnTimeWindow,
    usn_strict_matching: bool,
    usn_include_deletes: bool,
    usn_report: Option<UsnScanReport>,
    usn_scanning: bool,
    usn_cancel: Arc<AtomicBool>,
    usn_scan_request: u64,
    usn_activity_request: u64,
    usn_activity_cancel: Option<Arc<AtomicBool>>,
    usn_activity_by_drive: HashMap<u8, Result<(), String>>,
    usn_view: workspace::UsnView,

    history_req_counter: u64,
    active_history_req: u64,
    history_cancel: Arc<AtomicBool>,
    history_loading_path: Option<String>,
    active_file_history: Option<Arc<FileUsnHistory>>,
    history_cache: HashMap<String, Arc<FileUsnHistory>>,

    strings_req_counter: u64,
    active_strings_req: u64,
    strings_cancel: Arc<AtomicBool>,
    strings_loading_path: Option<String>,
    active_strings_report: Option<FileStringsReport>,
    strings_query: String,
    strings_preset: StringsPreset,
    filtered_string_indices: Vec<usize>,
    strings_filter_dirty: bool,

    path_scanning: bool,
    yara_rescanning: bool,
    progress: Arc<ScanProgress>,
    tx: Sender<ScanEvent>,
    rx: Receiver<ScanEvent>,

    status_message: String,
    error_banner: Option<String>,
}

impl PathsParserApp {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            boot_time_display: system_boot_time_str(),
            filters: Vec::new(),
            deleted_usn_only: false,
            type_filter: TypeFilter::Any,
            ignore_folders: true,
            clean_noise: true,
            replace_filter: ReplaceFilter::All,
            search_query: String::new(),
            yara_scan_signed: false,
            sort_col: SortColumn::Detections,
            sort_asc: false,
            entries: Vec::new(),
            seen_paths_lower: HashMap::new(),
            filtered_indices: Vec::new(),
            filter_dirty: false,
            selected_entry: None,
            inspector_width: 480.0,
            inspector_drag_anchor: None,
            path_width: None,
            path_drag_origin: None,
            last_source: None,
            count_visible_total: 0,
            count_hidden_noise: 0,
            count_unsigned: 0,
            count_signed: 0,
            count_packed: 0,
            count_deleted: 0,
            count_deleted_with_usn: 0,
            count_not_mz: 0,
            count_yara: 0,
            count_replaced: 0,
            yara_modal_open: false,
            yara_editor_text: String::new(),
            compiled_yara: None,
            yara_error: None,
            yara_status_msg: None,
            usn_window: UsnTimeWindow::SinceBoot,
            usn_strict_matching: true,
            usn_include_deletes: false,
            usn_report: None,
            usn_scanning: false,
            usn_cancel: Arc::new(AtomicBool::new(false)),
            usn_scan_request: 0,
            usn_activity_request: 0,
            usn_activity_cancel: None,
            usn_activity_by_drive: HashMap::new(),
            usn_view: Default::default(),
            history_req_counter: 0,
            active_history_req: 0,
            history_cancel: Arc::new(AtomicBool::new(false)),
            history_loading_path: None,
            active_file_history: None,
            history_cache: HashMap::new(),
            strings_req_counter: 0,
            active_strings_req: 0,
            strings_cancel: Arc::new(AtomicBool::new(false)),
            strings_loading_path: None,
            active_strings_report: None,
            strings_query: String::new(),
            strings_preset: StringsPreset::All,
            filtered_string_indices: Vec::new(),
            strings_filter_dirty: false,
            path_scanning: false,
            yara_rescanning: false,
            progress: Arc::new(ScanProgress::new()),
            tx,
            rx,
            status_message: "Ready — load C:\\Search results.txt, open a dump, or scan a folder."
                .to_string(),
            error_banner: None,
        }
    }

    fn is_entry_hidden_by_base_toggles(&self, e: &ScannedEntry) -> bool {
        (self.ignore_folders && e.is_directory) || (self.clean_noise && e.is_temp_or_cache_noise())
    }

    fn reset_for_new_scan(&mut self) {
        self.cancel_usn_activity();
        self.usn_cancel.store(true, Ordering::Relaxed);
        self.usn_cancel = Arc::new(AtomicBool::new(false));
        self.usn_scan_request += 1;
        self.usn_scanning = false;
        self.error_banner = None;
        self.entries.clear();
        self.seen_paths_lower.clear();
        self.filtered_indices.clear();
        self.selected_entry = None;
        self.usn_report = None;
        self.usn_view = Default::default();
        self.replace_filter = ReplaceFilter::All;
        self.deleted_usn_only = false;
        self.usn_activity_by_drive.clear();
        self.clear_file_history();
        self.clear_file_strings();
        self.last_source = None;
        self.filters.clear();
        self.yara_modal_open = false;
        self.progress.reset(0);
        self.recompute_counts();
    }

    fn start_scan_file(&mut self, path: &Path, ctx: &egui::Context) {
        if self.path_scanning || self.yara_rescanning {
            return;
        }
        if !path.exists() {
            self.error_banner = Some(format!(
                "File not found: {}. Save your dump there first and click again.",
                path.display()
            ));
            return;
        }

        self.reset_for_new_scan();
        self.path_scanning = true;

        self.status_message = format!("Parsing & normalizing paths from {}...", path.display());

        let config = ScanConfig {
            yara_scan_signed: self.yara_scan_signed,
            yara: self.compiled_yara.clone(),
        };

        load_and_scan_file(
            path,
            config,
            self.progress.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn start_folder_scan(&mut self, folder: PathBuf, ctx: &egui::Context) {
        if self.path_scanning || self.yara_rescanning {
            return;
        }
        self.reset_for_new_scan();
        self.path_scanning = true;

        self.status_message = format!("Walking & scanning folder {}...", folder.display());

        let config = ScanConfig {
            yara_scan_signed: self.yara_scan_signed,
            yara: self.compiled_yara.clone(),
        };

        spawn_folder_scan(
            folder,
            config,
            self.progress.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn cancel_usn_activity(&mut self) {
        self.usn_activity_request += 1;
        self.usn_activity_by_drive.clear();
        if let Some(cancel) = self.usn_activity_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    fn set_usn_window(&mut self, window: UsnTimeWindow, ctx: &egui::Context) {
        if self.usn_window == window {
            return;
        }
        self.usn_window = window;
        self.clear_file_history();
        let rerun_replace = self.invalidate_replace_scan();
        self.trigger_usn_activity_refresh(ctx);
        if rerun_replace {
            self.start_usn_scan(ctx);
        }
    }

    fn invalidate_replace_scan(&mut self) -> bool {
        let rerun_replace = self.usn_report.take().is_some() || self.usn_scanning;
        if rerun_replace {
            self.usn_scan_request += 1;
            self.usn_cancel.store(true, Ordering::Relaxed);
            self.usn_cancel = Arc::new(AtomicBool::new(false));
            self.usn_scanning = false;
            self.usn_view.clear_results();
            for entry in &mut self.entries {
                entry.replace_types.clear();
            }
            self.recompute_counts();
            self.filter_dirty = true;
        }
        rerun_replace
    }

    fn trigger_usn_activity_refresh(&mut self, ctx: &egui::Context) {
        if self.path_scanning {
            return;
        }
        self.cancel_usn_activity();
        let mut had_activity = false;
        let paths: HashSet<_> = self
            .entries
            .iter_mut()
            .filter(|e| !e.is_directory)
            .map(|e| {
                had_activity |= e.usn_activity.take().is_some();
                e.path_lower.clone()
            })
            .collect();
        if paths.is_empty() {
            return;
        }
        if had_activity {
            self.recompute_counts();
            self.filter_dirty = true;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.usn_activity_cancel = Some(cancel.clone());
        spawn_usn_activity_refresh(
            self.usn_activity_request,
            paths,
            self.usn_window,
            cancel,
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn start_yara_rescan(&mut self, ctx: &egui::Context) {
        if self.path_scanning || self.yara_rescanning || self.entries.is_empty() {
            return;
        }
        let Some(yara) = self.compiled_yara.clone() else {
            return;
        };

        let targets: Vec<_> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                let scan_main = e.exists
                    && !e.is_directory
                    && (self.yara_scan_signed || e.signature != SignatureStatus::Signed);
                (e.exists && (scan_main || e.has_hidden_ads())).then(|| {
                    let ads_names = e.ads_streams.iter().map(|s| s.name.clone()).collect();
                    (i, e.path.clone(), scan_main, ads_names)
                })
            })
            .collect();

        if targets.is_empty() {
            self.status_message = "No eligible files on disk to scan with YARA.".to_string();
            return;
        }

        self.yara_rescanning = true;
        self.status_message = format!("Running custom YARA across {} files...", targets.len());
        spawn_yara_rescan(
            targets,
            yara,
            self.progress.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn start_usn_scan(&mut self, ctx: &egui::Context) {
        if self.usn_scanning || self.path_scanning {
            return;
        }
        if self.entries.is_empty() {
            self.error_banner = Some(
                "Load dump paths first (click \"C:\\Search results.txt\" or \"Open .txt\") — Replace checks only files from the dump."
                    .to_string(),
            );
            return;
        }

        let dump_paths_lower: Arc<HashSet<String>> = Arc::new(
            self.entries
                .iter()
                .filter(|e| !e.is_directory)
                .map(|e| e.path_lower.clone())
                .collect(),
        );
        if dump_paths_lower.is_empty() {
            self.status_message = "No file paths available to scan for replacements.".to_string();
            return;
        }
        let confirmed_binary_paths_lower: Arc<HashSet<String>> = Arc::new(
            self.entries
                .iter()
                .filter(|e| {
                    e.exists
                        && (e.kind.has_active_content()
                            || e.kind.is_zip_container()
                            || e.ads_streams.iter().any(|stream| stream.is_mz))
                })
                .map(|e| e.path_lower.clone())
                .collect(),
        );
        let confirmed_routine_paths_lower = Arc::new(
            self.entries
                .iter()
                .filter(|e| e.is_confirmed_routine_data())
                .map(|e| e.path_lower.clone())
                .collect(),
        );

        self.error_banner = None;
        self.usn_scanning = true;
        self.usn_scan_request += 1;
        self.usn_view.cancelled = false;
        self.clear_file_history();
        self.status_message = format!(
            "Scanning USN Journal replacements across {} dump files ({})...",
            dump_paths_lower.len(),
            self.usn_window.label(),
        );

        let options = UsnScanOptions {
            window: self.usn_window,
            strict_matching: self.usn_strict_matching,
            include_deletes: self.usn_include_deletes,
            dump_paths_lower,
            confirmed_binary_paths_lower,
            confirmed_routine_paths_lower,
            cargo_metadata_paths: self
                .entries
                .iter()
                .filter(|e| e.cargo_metadata_candidate())
                .map(|e| e.path_lower.clone())
                .collect(),
        };
        spawn_usn_scan(
            self.usn_scan_request,
            options,
            self.usn_cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn select_file_entry(&mut self, entry_idx: usize) {
        if self.selected_entry == Some(entry_idx) {
            return;
        }
        self.clear_file_strings();
        self.selected_entry = Some(entry_idx);
        self.active_history_req = 0;
        self.history_cancel.store(true, Ordering::Relaxed);
        self.history_loading_path = None;
        self.active_file_history = None;
    }

    fn request_file_history(&mut self, path: &str, force_refresh: bool, ctx: &egui::Context) {
        if !force_refresh {
            if self.active_file_history.as_ref().is_some_and(|history| {
                history.window == self.usn_window && history.target_path.eq_ignore_ascii_case(path)
            }) || self
                .history_loading_path
                .as_deref()
                .is_some_and(|loading| loading.eq_ignore_ascii_case(path))
            {
                return;
            }
            if let Some(cached) = self.history_cache.get(&path.to_lowercase()).cloned() {
                self.active_history_req = 0;
                self.history_cancel.store(true, Ordering::Relaxed);
                self.history_loading_path = None;
                self.active_file_history = Some(cached);
                return;
            }
        }
        self.history_req_counter += 1;
        self.history_cancel.store(true, Ordering::Relaxed);
        self.history_cancel = Arc::new(AtomicBool::new(false));
        self.active_history_req = self.history_req_counter;
        self.history_loading_path = Some(path.to_string());
        self.active_file_history = None;
        spawn_file_history_scan(
            self.active_history_req,
            path.to_string(),
            self.usn_window,
            self.history_cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn clear_file_history(&mut self) {
        self.active_history_req = 0;
        self.history_cancel.store(true, Ordering::Relaxed);
        self.history_loading_path = None;
        self.active_file_history = None;
        self.history_cache.clear();
    }

    fn request_file_strings(&mut self, path: &str, ctx: &egui::Context) {
        if self
            .active_strings_report
            .as_ref()
            .is_some_and(|cur| cur.target_path.eq_ignore_ascii_case(path))
            || self
                .strings_loading_path
                .as_deref()
                .is_some_and(|loading| loading.eq_ignore_ascii_case(path))
        {
            return;
        }
        self.clear_file_strings();
        self.strings_cancel = Arc::new(AtomicBool::new(false));
        self.strings_req_counter += 1;
        self.active_strings_req = self.strings_req_counter;
        self.strings_loading_path = Some(path.to_string());
        spawn_file_strings_scan(
            self.active_strings_req,
            path.to_string(),
            self.strings_cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
    }

    fn clear_file_strings(&mut self) {
        self.strings_cancel.store(true, Ordering::Relaxed);
        self.active_strings_req = 0;
        self.strings_loading_path = None;
        self.active_strings_report = None;
        self.filtered_string_indices.clear();
    }

    fn rebuild_filtered_strings(&mut self) {
        self.filtered_string_indices.clear();
        let Some(rep) = &self.active_strings_report else {
            self.strings_filter_dirty = false;
            return;
        };
        let q = self.strings_query.trim().to_lowercase();
        let terms: Vec<&str> = q
            .split([',', '|'])
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .collect();

        if terms.is_empty() && self.strings_preset == StringsPreset::All {
            self.filtered_string_indices.extend(0..rep.strings.len());
            self.strings_filter_dirty = false;
            return;
        }
        for (i, s) in rep.strings.iter().enumerate() {
            if !self.strings_preset.matches(&s.text_lower) {
                continue;
            }
            if !terms.is_empty() && !terms.iter().any(|t| s.text_lower.contains(t)) {
                continue;
            }
            self.filtered_string_indices.push(i);
        }
        self.strings_filter_dirty = false;
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        let mut counts_dirty = false;
        let mut counted = self.entries.len();
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                ScanEvent::FolderSkipped(count) => {
                    self.error_banner = Some(format!(
                        "Partial folder scan · {count} inaccessible entries or links skipped"
                    ));
                }
                ScanEvent::PathsLoaded { source, total } => {
                    let reserve = total.min(65536);
                    self.entries.reserve(reserve);
                    self.seen_paths_lower.reserve(reserve);
                    self.filtered_indices.reserve(reserve);
                    self.last_source = Some(source.clone());
                    self.status_message = format!("Scanning {total} paths from {source}...");
                }
                ScanEvent::PathsBatch(mut batch) => {
                    if let Some(report) = &self.usn_report {
                        apply_usn_matches(&mut batch, report);
                    }
                    for item in batch {
                        if let Some(&existing_idx) = self.seen_paths_lower.get(&item.path_lower) {
                            let existing = &mut self.entries[existing_idx];
                            existing.occurrences += item.occurrences;
                            if existing.raw_as_written.is_none() {
                                existing.raw_as_written = item.raw_as_written;
                            }
                        } else {
                            let idx = self.entries.len();
                            self.seen_paths_lower.insert(item.path_lower.clone(), idx);
                            self.entries.push(item);
                        }
                    }
                    self.filter_dirty = true;
                }
                ScanEvent::PathsFinished {
                    elapsed_ms,
                    cancelled,
                    yara_errors,
                } => {
                    self.path_scanning = false;
                    self.count_entries_from(counted);
                    counted = self.entries.len();
                    if self
                        .last_source
                        .as_deref()
                        .map(|s| s.starts_with("Folder:"))
                        .unwrap_or(false)
                        && self.count_yara > 0
                    {
                        self.set_file_filter(FileFilter::YaraHits);
                    }
                    self.filter_dirty = true;
                    let total = self.progress.processed.load(Ordering::Relaxed);
                    let speed = (total as u128 * 1000)
                        .checked_div(elapsed_ms)
                        .unwrap_or(total as u128);
                    self.status_message = if cancelled {
                        format!("Cancelled — {total} paths processed in {elapsed_ms} ms.")
                    } else {
                        format!(
                            "Scanned {total} paths in {elapsed_ms} ms ({speed}/s)  ·  {} YARA  ·  {} packed  ·  {} unsigned",
                            self.count_yara, self.count_packed, self.count_unsigned
                        )
                    };
                    if yara_errors > 0 {
                        self.status_message
                            .push_str(&format!(" · {yara_errors} YARA targets skipped or failed"));
                    }
                    if !cancelled {
                        self.trigger_usn_activity_refresh(ctx);
                    }
                }
                ScanEvent::UsnActivityEnriched {
                    request_id,
                    mut report,
                } => {
                    if request_id != self.usn_activity_request {
                        continue;
                    }
                    self.usn_activity_cancel = None;
                    self.usn_activity_by_drive = report.by_drive;
                    for e in &mut self.entries {
                        e.usn_activity = report.by_full_path.remove(&e.path_lower);
                    }
                    counts_dirty = true;
                    self.filter_dirty = true;
                }
                ScanEvent::YaraRescanFinished {
                    updates,
                    elapsed_ms,
                    cancelled,
                    yara_errors,
                } => {
                    self.yara_rescanning = false;
                    if cancelled {
                        self.status_message = "YARA scan cancelled.".to_string();
                        continue;
                    }
                    for e in &mut self.entries {
                        e.yara_hits.clear();
                        e.yara_incomplete = false;
                    }
                    for (idx, hits, incomplete) in updates {
                        if let Some(entry) = self.entries.get_mut(idx) {
                            entry.yara_hits = hits;
                            entry.yara_incomplete = incomplete;
                        }
                    }
                    self.recompute_counts();
                    self.filter_dirty = true;
                    self.status_message = format!(
                        "YARA finished in {elapsed_ms} ms — {} flagged.",
                        self.count_yara
                    );
                    if yara_errors > 0 {
                        self.status_message
                            .push_str(&format!(" · {yara_errors} YARA targets skipped or failed"));
                    }
                }
                ScanEvent::UsnFinished {
                    request_id,
                    report,
                    cancelled,
                } => {
                    if request_id != self.usn_scan_request || report.window != self.usn_window {
                        continue;
                    }
                    self.usn_scanning = false;
                    if cancelled {
                        self.usn_view.cancelled = true;
                        self.status_message =
                            format!("USN replacements · {} · cancelled.", report.window.label());
                        continue;
                    }
                    self.clear_file_history();
                    apply_usn_matches(&mut self.entries, &report);
                    self.recompute_counts();
                    self.filter_dirty = true;

                    let review_count = report
                        .findings
                        .iter()
                        .filter(|f| f.replace_type.needs_review())
                        .count();
                    let elapsed = report.elapsed_ms;
                    let records = report.total_usn_records;

                    self.status_message = format!(
                        "USN replacements · {} · {elapsed} ms · {records} records · {review_count} to review.",
                        report.window.label(),
                    );
                    self.usn_report = Some(report);
                    self.usn_view.clear_results();
                }
                ScanEvent::FileHistoryFinished {
                    request_id,
                    history,
                } => {
                    if request_id == self.active_history_req && history.window == self.usn_window {
                        let history = Arc::new(history);
                        let key = history.target_path.to_lowercase();
                        if history.error.is_none() {
                            if self.history_cache.len() >= 16 {
                                self.history_cache.clear();
                            }
                            self.history_cache.insert(key, history.clone());
                        }
                        self.history_loading_path = None;
                        self.active_file_history = Some(history);
                    }
                }
                ScanEvent::FileStringsFinished { request_id, report } => {
                    if request_id == self.active_strings_req {
                        self.strings_loading_path = None;
                        self.active_strings_report = Some(report);
                        self.strings_filter_dirty = true;
                    }
                }
                ScanEvent::Error(msg) => {
                    self.path_scanning = false;
                    self.yara_rescanning = false;
                    self.error_banner = Some(msg.clone());
                    self.status_message = msg;
                }
            }
        }
        if counts_dirty {
            self.recompute_counts();
        } else if counted < self.entries.len() {
            self.count_entries_from(counted);
        }
    }

    fn recompute_counts(&mut self) {
        self.count_visible_total = 0;
        self.count_hidden_noise = 0;
        self.count_unsigned = 0;
        self.count_signed = 0;
        self.count_packed = 0;
        self.count_deleted = 0;
        self.count_deleted_with_usn = 0;
        self.count_not_mz = 0;
        self.count_yara = 0;
        self.count_replaced = 0;
        self.count_entries_from(0);
    }

    fn count_entries_from(&mut self, start: usize) {
        for e in &self.entries[start..] {
            if self.ignore_folders && e.is_directory {
                continue;
            }
            if e.is_temp_or_cache_noise() {
                self.count_hidden_noise += 1;
                if self.clean_noise {
                    continue;
                }
            }

            self.count_visible_total += 1;
            match e.signature {
                SignatureStatus::Signed | SignatureStatus::SignerMatch => self.count_signed += 1,
                SignatureStatus::NotSigned | SignatureStatus::InvalidSignature => {
                    self.count_unsigned += 1
                }
                SignatureStatus::Deleted => {
                    self.count_deleted += 1;
                    if e.has_history_evidence() {
                        self.count_deleted_with_usn += 1;
                    }
                }
                SignatureStatus::NotMz => self.count_not_mz += 1,
                SignatureStatus::Unknown | SignatureStatus::Unverified => {}
            }
            if e.is_packed() {
                self.count_packed += 1;
            }
            if e.has_yara() {
                self.count_yara += 1;
            }
            if e.has_replace() {
                self.count_replaced += 1;
            }
        }
    }

    fn set_file_filter(&mut self, next: FileFilter) {
        if next == FileFilter::Deleted && !self.filters.contains(&next) {
            self.deleted_usn_only = false;
            if self.sort_col != SortColumn::Usn {
                self.sort_col = SortColumn::Usn;
                self.sort_asc = false;
            }
        }
        self.filters.clear();
        if next != FileFilter::All {
            self.filters.push(next);
        }
        self.replace_filter = ReplaceFilter::All;
        self.filter_dirty = true;
    }

    fn rebuild_filtered(&mut self) {
        let q = self.search_query.trim().to_lowercase();
        let filters = &self.filters;
        let tfilter = self.type_filter;

        self.filtered_indices.clear();
        for (idx, e) in self.entries.iter().enumerate() {
            if self.is_entry_hidden_by_base_toggles(e) {
                continue;
            }

            let pass_type = filters.contains(&FileFilter::Deleted)
                && e.signature == SignatureStatus::Deleted
                || match tfilter {
                    TypeFilter::Any => true,
                    TypeFilter::Folders => e.is_directory,
                    TypeFilter::Dlls => e.kind.is_internal_dll(),
                    TypeFilter::Exes => e.kind.is_internal_exe(),
                    TypeFilter::Drivers => e.kind.is_internal_driver(),
                    TypeFilter::PackedPe => e.is_packed(),
                    TypeFilter::ExtensionMismatch => {
                        e.extension_mismatch.is_some() || e.kind == FileKind::DamagedPe
                    }
                };
            if !pass_type {
                continue;
            }

            let pass_filter = filters.is_empty()
                || filters.iter().any(|filter| match filter {
                    FileFilter::All => true,
                    FileFilter::YaraHits => e.has_yara(),
                    FileFilter::Packed => e.is_packed(),
                    FileFilter::Unsigned => e.signature.is_unsigned_or_suspicious(),
                    FileFilter::Signed => matches!(
                        e.signature,
                        SignatureStatus::Signed | SignatureStatus::SignerMatch
                    ),
                    FileFilter::Deleted => {
                        e.signature == SignatureStatus::Deleted
                            && (!self.deleted_usn_only || e.has_history_evidence())
                    }
                    FileFilter::Replaced => e.has_replace(),
                    FileFilter::NotMz => e.signature == SignatureStatus::NotMz,
                });
            if self.replace_filter != ReplaceFilter::All
                && !e
                    .replace_types
                    .iter()
                    .any(|&kind| self.replace_filter.matches(kind))
            {
                continue;
            }
            if !pass_filter {
                continue;
            }

            if !q.is_empty() {
                let matches = |s: &str| s.to_lowercase().contains(&q);
                if !(e.path_lower.contains(&q)
                    || e.sha256.as_deref().is_some_and(|s| s.contains(&q))
                    || e.raw_as_written.as_deref().is_some_and(matches)
                    || e.signer.as_deref().is_some_and(matches)
                    || e.yara_hits.iter().any(|r| matches(r))
                    || e.packer_verdict().is_some_and(matches)
                    || e.usn_activity
                        .as_ref()
                        .and_then(|u| u.renamed_from.as_deref())
                        .is_some_and(matches))
                {
                    continue;
                }
            }
            self.filtered_indices.push(idx);
        }

        let sort_col = self.sort_col;
        let asc = self.sort_asc;
        let entries = &self.entries;

        let compare = |&a: &usize, &b: &usize| {
            let ea = &entries[a];
            let eb = &entries[b];

            let ord = match sort_col {
                SortColumn::Path => ea.path_lower.cmp(&eb.path_lower),
                SortColumn::Status => ea.presence.label().cmp(eb.presence.label()),
                SortColumn::Signature => sig_rank(ea.signature).cmp(&sig_rank(eb.signature)),
                SortColumn::Kind => ea.display_type_label().cmp(eb.display_type_label()),
                SortColumn::Entropy => ea
                    .entropy
                    .unwrap_or(-1.0)
                    .partial_cmp(&eb.entropy.unwrap_or(-1.0))
                    .unwrap_or(std::cmp::Ordering::Equal),
                SortColumn::Usn => ea.usn_action_count().cmp(&eb.usn_action_count()),
                SortColumn::LastActivity => ea.usn_last_timestamp().cmp(&eb.usn_last_timestamp()),
                SortColumn::Replace => ea.replace_types.len().cmp(&eb.replace_types.len()),
                SortColumn::Detections => detection_rank_score(ea)
                    .cmp(&detection_rank_score(eb))
                    .then_with(|| sig_rank(eb.signature).cmp(&sig_rank(ea.signature))),
            };

            let final_ord = if asc { ord } else { ord.reverse() };
            if matches!(sort_col, SortColumn::Usn | SortColumn::LastActivity) {
                return eb
                    .usn_activity
                    .is_some()
                    .cmp(&ea.usn_activity.is_some())
                    .then(final_ord)
                    .then_with(|| eb.usn_last_timestamp().cmp(&ea.usn_last_timestamp()))
                    .then_with(|| ea.path_lower.cmp(&eb.path_lower));
            }
            final_ord.then_with(|| ea.path_lower.cmp(&eb.path_lower))
        };
        if self.filtered_indices.len() >= 16384 && !self.path_scanning {
            use rayon::prelude::*;
            self.filtered_indices.par_sort_unstable_by(compare);
        } else {
            self.filtered_indices.sort_unstable_by(compare);
        }
        self.filter_dirty = false;
    }

    fn export_files_txt(&mut self) {
        if self.filter_dirty {
            self.rebuild_filtered();
        }
        if self.filtered_indices.is_empty() {
            return;
        }
        if let Some(save_path) = rfd::FileDialog::new()
            .set_file_name("paths_scan_results.txt")
            .add_filter("Text file", &["txt"])
            .save_file()
        {
            let mut out = format!("USN period: {}\n\n", self.usn_window.label());
            for &idx in &self.filtered_indices {
                let e = &self.entries[idx];
                let ent = e
                    .entropy
                    .map(|v| format!("{v:.2}"))
                    .unwrap_or_else(|| "-".to_string());
                let usn_cnt = e.usn_activity.as_ref().map_or_else(
                    || "-".to_string(),
                    |activity| activity.action_count.to_string(),
                );
                let sha = e.sha256.as_deref().unwrap_or("-");
                out.push_str(&format!(
                    "{:<16} {:<13} {:<9} {:<5} USN:{:<3} {}  {}\n",
                    e.presence.label(),
                    e.signature.as_str(),
                    e.display_type_label(),
                    ent,
                    usn_cnt,
                    sha,
                    e.path,
                ));
                if let Some(detail) = &e.extension_mismatch {
                    out.push_str(&format!("  Format: {detail}\n"));
                }
                if e.yara_incomplete {
                    out.push_str("  YARA incomplete\n");
                }
                for rule in &e.yara_hits {
                    out.push_str(&format!("  YARA match: {rule}\n"));
                }
            }
            match std::fs::write(&save_path, out) {
                Ok(_) => self.status_message = format!("Exported to {}", save_path.display()),
                Err(err) => self.error_banner = Some(format!("Export failed: {err}")),
            }
        }
    }

    fn export_replaces_txt(&mut self, filter: ReplaceFilter) {
        let Some(report) = &self.usn_report else {
            return;
        };
        if let Some(save_path) = rfd::FileDialog::new()
            .set_file_name("replaces.txt")
            .add_filter("Text file", &["txt"])
            .save_file()
        {
            let content = report.format_export(|kind| filter.matches(kind));
            match std::fs::write(&save_path, content) {
                Ok(_) => self.status_message = format!("Saved {}", save_path.display()),
                Err(err) => self.error_banner = Some(format!("Failed to save replaces.txt: {err}")),
            }
        }
    }

    fn clear_yara_results(&mut self) {
        for entry in &mut self.entries {
            entry.yara_hits.clear();
            entry.yara_incomplete = false;
        }
        self.recompute_counts();
        self.filter_dirty = true;
    }

    fn apply_yara_rules(&mut self) -> bool {
        match compile_custom_rules(&self.yara_editor_text) {
            Ok(compiled) => {
                let message = format!(
                    "Active rules ({}) · {}",
                    compiled.rule_names.len(),
                    compiled.rule_names.join(", "),
                );
                self.compiled_yara = Some(Arc::new(compiled));
                self.yara_error = None;
                self.yara_status_msg = Some(message.clone());
                self.status_message = message;
                self.clear_yara_results();
                true
            }
            Err(error) => {
                self.yara_error = Some(error);
                self.yara_status_msg = None;
                false
            }
        }
    }

    fn draw_yara_modal(&mut self, ctx: &egui::Context) {
        if !self.yara_modal_open {
            return;
        }

        let mut trigger_rescan = false;
        let mut trigger_folder: Option<PathBuf> = None;

        egui::Window::new("Custom YARA Rules")
            .collapsible(false)
            .resizable(true)
            .default_width(680.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(
                Frame::NONE
                    .fill(BG_SURFACE)
                    .corner_radius(12)
                    .stroke(Stroke::new(1.0, BORDER_FOCUS))
                    .inner_margin(Margin::same(18)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Paste or load custom YARA-X rules (multiple rules supported)")
                            .size(12.2)
                            .color(TEXT_SECONDARY),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if draw_small_mono_btn(ui, "✕ Close").clicked() {
                            self.yara_modal_open = false;
                        }
                    });
                });

                ui.add_space(10.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;

                    if draw_small_mono_btn(ui, "Paste Clipboard").clicked() {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            if let Ok(text) = cb.get_text() {
                                if !self.yara_editor_text.is_empty()
                                    && !self.yara_editor_text.ends_with('\n')
                                {
                                    self.yara_editor_text.push('\n');
                                }
                                self.yara_editor_text.push_str(&text);
                            }
                        }
                    }

                    if draw_small_mono_btn(ui, "Load .yar Files...").clicked() {
                        if let Some(files) = rfd::FileDialog::new()
                            .add_filter("YARA Rules", &["yar", "yara", "txt"])
                            .pick_files()
                        {
                            for p in files {
                                match std::fs::read_to_string(&p) {
                                    Ok(content) => {
                                        if !self.yara_editor_text.is_empty()
                                            && !self.yara_editor_text.ends_with('\n')
                                        {
                                            self.yara_editor_text.push('\n');
                                        }
                                        self.yara_editor_text.push_str(content.trim_start_matches('\u{FEFF}'));
                                        self.yara_editor_text.push('\n');
                                    }
                                    Err(error) => {
                                        self.yara_error = Some(format!("Cannot read '{}': {error}", p.display()));
                                    }
                                }
                            }
                        }
                    }

                    if draw_small_mono_btn(ui, "Clear").clicked() {
                        self.yara_editor_text.clear();
                        self.compiled_yara = None;
                        self.yara_error = None;
                        self.yara_status_msg = Some("Cleared custom YARA rules.".to_string());
                        self.clear_yara_results();
                    }

                    if ui.checkbox(
                        &mut self.yara_scan_signed,
                        RichText::new("Also scan signed binaries")
                            .size(11.6)
                            .color(TEXT_SECONDARY),
                    ).changed() {
                        self.clear_yara_results();
                    }
                });

                ui.add_space(8.0);

                Frame::NONE
                    .fill(BG_INPUT_DEEP)
                    .corner_radius(8)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(260.0)
                            .show(ui, |ui| {
                                ui.add_sized(
                                    Vec2::new(ui.available_width(), 245.0),
                                    egui::TextEdit::multiline(&mut self.yara_editor_text)
                                        .frame(Frame::NONE)
                                        .code_editor()
                                        .hint_text(
                                            "import \"pe\"\n\nrule Inject_APIs {\n    strings:\n        $a = \"WriteProcessMemory\" ascii\n    condition:\n        uint16(0) == 0x5A4D and $a\n}",
                                        ),
                                );
                            });
                    });

                ui.add_space(8.0);

                if let Some(err) = &self.yara_error {
                    egui::ScrollArea::vertical().max_height(50.0).show(ui, |ui| {
                        ui.label(RichText::new(err).monospace().size(11.5).color(TAG_CRIT_FG));
                    });
                    ui.add_space(6.0);
                } else if let Some(ok_msg) = &self.yara_status_msg {
                    ui.label(RichText::new(ok_msg).size(11.8).color(TAG_OK_FG));
                    ui.add_space(6.0);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;

                    if draw_animated_button(ui, "yara_apply", "Apply Rules", true, true).clicked() {
                        self.apply_yara_rules();
                    }

                    if draw_animated_button(ui, "yara_apply_folder", "Apply & Scan Folder...", false, true).clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        && self.apply_yara_rules()
                    {
                        trigger_folder = Some(dir);
                    }

                    if !self.entries.is_empty()
                        && draw_animated_button(
                            ui, "yara_apply_loaded", "Apply & Scan Loaded Paths", false, true,
                        ).clicked()
                        && self.apply_yara_rules()
                    {
                        trigger_rescan = true;
                    }
                });
            });

        if trigger_rescan {
            self.yara_modal_open = false;

            self.start_yara_rescan(ctx);
        } else if let Some(dir) = trigger_folder {
            self.yara_modal_open = false;
            self.start_folder_scan(dir, ctx);
        }
    }
}

impl eframe::App for PathsParserApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_events(&ctx);

        if !self.yara_modal_open {
            let fullscreen = ctx.input(|input| input.viewport().fullscreen.unwrap_or(false));
            if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::F11)) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!fullscreen));
            } else if fullscreen
                && !self.usn_view.open
                && ctx
                    .input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
            }
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(first) = dropped.first() {
            let path = first.path();
            if !path.as_os_str().is_empty() {
                if path.is_dir() {
                    self.start_folder_scan(path.to_path_buf(), &ctx);
                } else {
                    self.start_scan_file(path, &ctx);
                }
            }
        }

        self.draw_workspace(ui, &ctx);
        self.draw_yara_modal(&ctx);

        if self.path_scanning
            || self.yara_rescanning
            || self.usn_scanning
            || self.history_loading_path.is_some()
            || self.strings_loading_path.is_some()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(45));
        }
    }
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t)
        .round()
        .clamp(0.0, 255.0) as u8
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    Color32::from_rgb(
        lerp_u8(a.r(), b.r(), t),
        lerp_u8(a.g(), b.g(), t),
        lerp_u8(a.b(), b.b(), t),
    )
}

fn draw_animated_button(
    ui: &mut egui::Ui,
    id_salt: &str,
    label: &str,
    primary_white: bool,
    enabled: bool,
) -> egui::Response {
    let font = FontId::proportional(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), TEXT_PRIMARY);
    let desired = Vec2::new((galley.size().x + 24.0).max(76.0), 30.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(desired, sense);
    let t = ui
        .ctx()
        .animate_bool_responsive(ui.make_persistent_id(id_salt), enabled && resp.hovered());

    if primary_white {
        let fill = if enabled {
            lerp_color(PURE_WHITE_FILL, Color32::WHITE, t)
        } else {
            BG_ELEVATED
        };
        let fg = if enabled { TEXT_ON_WHITE } else { TEXT_MUTED };
        ui.painter().rect_filled(rect, 5, fill);
        ui.painter()
            .text(rect.center(), egui::Align2::CENTER_CENTER, label, font, fg);
    } else {
        let fill = lerp_color(BG_ELEVATED, BG_ELEVATED_HOVER, t);
        let border = lerp_color(BORDER_SUBTLE, BORDER_FOCUS, t);
        let fg = if enabled {
            lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, t * 0.8 + 0.2)
        } else {
            TEXT_MUTED
        };
        ui.painter().rect_filled(rect, 5, fill);
        ui.painter()
            .rect_stroke(rect, 5, Stroke::new(1.0, border), StrokeKind::Inside);
        ui.painter()
            .text(rect.center(), egui::Align2::CENTER_CENTER, label, font, fg);
    }
    resp
}

fn draw_mono_pill(ui: &mut egui::Ui, id_salt: &str, label: &str, active: bool) -> egui::Response {
    let font = FontId::proportional(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), TEXT_PRIMARY);
    let desired = Vec2::new(galley.size().x + 18.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let hover_t = ui
        .ctx()
        .animate_bool_responsive(ui.make_persistent_id(id_salt), resp.hovered());
    let act_t = ui
        .ctx()
        .animate_bool_responsive(ui.make_persistent_id((id_salt, "pill_act")), active);

    let fill = if act_t > 0.01 {
        lerp_color(BG_ELEVATED, PURE_WHITE_FILL, act_t)
    } else {
        lerp_color(BG_ELEVATED, BG_ELEVATED_HOVER, hover_t)
    };
    ui.painter().rect_filled(rect, 6, fill);
    if act_t < 0.5 {
        let bd = lerp_color(BORDER_SUBTLE, BORDER_FOCUS, hover_t);
        ui.painter()
            .rect_stroke(rect, 6, Stroke::new(1.0, bd), StrokeKind::Inside);
    }
    let fg = if act_t > 0.5 {
        TEXT_ON_WHITE
    } else {
        lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, hover_t)
    };
    ui.painter()
        .text(rect.center(), egui::Align2::CENTER_CENTER, label, font, fg);
    resp
}

fn draw_small_mono_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).size(11.3).color(TEXT_SECONDARY))
            .fill(BG_ELEVATED)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .corner_radius(6)
            .min_size(Vec2::new(0.0, 23.0)),
    )
}

fn detection_rank_score(e: &ScannedEntry) -> usize {
    e.yara_hits.len() * 1_000
        + usize::from(e.is_suspicious_packed()) * 700
        + e.replace_types.len() * 650
        + usize::from(e.bam_executed_time.is_some() && !e.exists) * 600
        + usize::from(e.extension_mismatch.is_some()) * 400
        + e.ads_streams.len() * 350
        + usize::from(e.unicode_spoof.is_some()) * 350
        + usize::from(e.damaged_pe_detail.is_some()) * 250
        + usize::from(e.bam_executed_time.is_some()) * 120
        + e.usn_action_count().min(80) * 3
}

fn sig_rank(sig: SignatureStatus) -> u8 {
    match sig {
        SignatureStatus::SignerMatch => 0,
        SignatureStatus::InvalidSignature => 1,
        SignatureStatus::NotSigned => 2,
        SignatureStatus::Deleted => 3,
        SignatureStatus::NotMz => 4,
        SignatureStatus::Signed => 5,
        SignatureStatus::Unknown | SignatureStatus::Unverified => 6,
    }
}

fn format_number(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn copy_to_clipboard(text: &str) {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text.to_string());
    }
}

pub fn apply_dark_theme(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.animation_time = 0.12;

    let mut visuals = egui::Visuals::dark();
    visuals.window_shadow = egui::Shadow::NONE;
    visuals.popup_shadow = egui::Shadow::NONE;
    style
        .text_styles
        .insert(egui::TextStyle::Body, FontId::proportional(13.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, FontId::proportional(13.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, FontId::monospace(12.5));
    visuals.window_fill = BG_SURFACE;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = BG_INPUT_DEEP;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.window_corner_radius = CornerRadius::same(12);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(5);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = BG_ELEVATED_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_FOCUS);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = PURE_WHITE_FILL;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, TEXT_ON_WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

    visuals.selection.bg_fill = Color32::from_rgb(56, 56, 68);
    visuals.selection.stroke = Stroke::new(1.0, PURE_WHITE_FILL);
    style.visuals = visuals;
    ctx.set_style_of(egui::Theme::Dark, style);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    struct LiveUsnFixture {
        root: PathBuf,
        files: Vec<PathBuf>,
    }

    #[cfg(windows)]
    impl Drop for LiveUsnFixture {
        fn drop(&mut self) {
            for path in &self.files {
                let _ = std::fs::remove_file(path);
            }
            let _ = std::fs::remove_dir(self.root.join("Cache_Data"));
            let _ = std::fs::remove_dir(self.root.join("Renamed"));
            let _ = std::fs::remove_dir(self.root.join("Source"));
            let _ = std::fs::remove_dir(&self.root);
        }
    }

    #[cfg(windows)]
    fn wait_for(
        app: &mut PathsParserApp,
        ctx: &egui::Context,
        ready: impl Fn(&PathsParserApp) -> bool,
    ) {
        use std::time::{Duration, Instant};
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            app.poll_events(ctx);
            assert!(app.error_banner.is_none(), "{:?}", app.error_banner);
            if ready(app) {
                return;
            }
            assert!(Instant::now() < deadline, "{}", app.status_message);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an elevated Windows process and an active NTFS USN journal"]
    fn live_ntfs_usn_parent_rename() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("usn-folder-{}-{unique}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let cache = root.join("Cache_Data");
        let later = root.join("Renamed");
        let source = root.join("Source");
        let dump = root.join("dump.txt");
        let name = format!("report-{unique}.db");
        let before = cache.join(&name);
        let after = later.join(&name);
        let incoming = source.join("incoming.data");
        let _fixture = LiveUsnFixture {
            root,
            files: vec![
                dump.clone(),
                before.clone(),
                after.clone(),
                incoming.clone(),
            ],
        };
        fs::create_dir(&cache).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(&before, b"old content").unwrap();
        fs::write(&incoming, b"replacement content").unwrap();
        fs::remove_file(&before).unwrap();
        fs::rename(&incoming, &before).unwrap();
        fs::rename(&cache, &later).unwrap();
        let path = after.to_str().unwrap();
        fs::write(&dump, path).unwrap();
        let ctx = egui::Context::default();
        let mut app = PathsParserApp::new();
        app.usn_strict_matching = true;
        app.usn_window = UsnTimeWindow::SinceBoot;
        app.start_scan_file(&dump, &ctx);
        wait_for(&mut app, &ctx, |app| {
            !app.path_scanning && app.usn_activity_cancel.is_none()
        });
        assert!(app.entries[0].usn_activity.is_some());
        app.start_usn_scan(&ctx);
        wait_for(&mut app, &ctx, |app| !app.usn_scanning);
        let report = app.usn_report.as_ref().unwrap();
        assert!(report.drive_errors.is_empty(), "{:?}", report.drive_errors);
        let hit = report
            .findings
            .iter()
            .find(|f| f.replace_type == ReplaceType::Explorer)
            .unwrap();
        let old = before.to_string_lossy().to_lowercase();
        assert_eq!(hit.full_path_lower, Some(path.to_lowercase()));
        assert_eq!(hit.event_path.as_ref().unwrap().to_lowercase(), old);
        let history = crate::usn_replace::query_file_usn_history(
            path,
            app.usn_window,
            &AtomicBool::new(false),
        );
        assert!(history.error.is_none(), "{:?}", history.error);
        assert!(
            history
                .events
                .iter()
                .any(|e| e.event_path().to_lowercase() == old)
        );
        println!(
            "Move linked across folder rename; {} records",
            report.total_usn_records
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an elevated Windows process and an active NTFS USN journal"]
    fn live_ntfs_usn_cache_lifecycle() {
        use crate::usn_replace::query_file_usn_history;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("paths-parser-usn-{}-{unique}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let cache = root.join("Cache_Data");
        let source = root.join("Source");
        let dump = root.join("dump.txt");
        let index = cache.join(format!("index-{unique}"));
        let log = cache.join(format!("session-{unique}.log"));
        let renamed = cache.join(format!("renamed-{unique}.cache"));
        let previous_name = source.join(format!("previous-{unique}.log"));
        let replaced = cache.join(format!("catalog-{unique}.db"));
        let incoming = source.join(format!("incoming-{unique}.data"));
        let _fixture = LiveUsnFixture {
            root,
            files: [
                &dump,
                &index,
                &log,
                &renamed,
                &previous_name,
                &replaced,
                &incoming,
            ]
            .into_iter()
            .cloned()
            .collect(),
        };
        fs::create_dir(&cache).unwrap();
        fs::create_dir(&source).unwrap();
        for path in [&index, &log, &previous_name, &replaced, &incoming] {
            fs::write(path, b"2026-01-01 09:00:00 INFO routine cache data\n").unwrap();
        }
        fs::remove_file(&index).unwrap();
        fs::remove_file(&log).unwrap();
        fs::rename(&previous_name, &renamed).unwrap();
        fs::remove_file(&renamed).unwrap();
        fs::remove_file(&replaced).unwrap();
        fs::rename(&incoming, &replaced).unwrap();

        let paths = [&index, &log, &renamed, &replaced].map(|path| path.to_str().unwrap());
        fs::write(&dump, paths.join("\n")).unwrap();
        let ctx = egui::Context::default();
        let mut app = PathsParserApp::new();
        app.clean_noise = true;
        app.usn_include_deletes = true;
        app.usn_strict_matching = true;
        app.usn_window = UsnTimeWindow::SinceBoot;
        app.start_scan_file(&dump, &ctx);
        wait_for(&mut app, &ctx, |app| {
            !app.path_scanning && app.usn_activity_cancel.is_none()
        });
        assert_eq!(app.entries.len(), paths.len());

        let deleted_paths = &paths[..3];
        app.set_file_filter(FileFilter::Deleted);
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices.len(), deleted_paths.len());
        for &idx in &app.filtered_indices {
            let entry = &app.entries[idx];
            assert!(
                deleted_paths
                    .iter()
                    .any(|path| path.to_lowercase() == entry.path_lower)
            );
            assert_eq!(entry.display_type_label(), "Deleted");
        }

        for window in [UsnTimeWindow::SinceBoot, UsnTimeWindow::FullJournal] {
            app.set_usn_window(window, &ctx);
            wait_for(&mut app, &ctx, |app| app.usn_activity_cancel.is_none());
            assert!(
                app.usn_activity_by_drive.values().any(Result::is_ok),
                "{:?}",
                app.usn_activity_by_drive
            );
            app.start_usn_scan(&ctx);
            wait_for(&mut app, &ctx, |app| !app.usn_scanning);
            let report = app.usn_report.as_ref().unwrap();
            assert_eq!(report.window, window);
            assert!(report.drive_errors.is_empty(), "{:?}", report.drive_errors);
            println!(
                "{} USN scan read {} records",
                window.label(),
                report.total_usn_records
            );
            for path in deleted_paths {
                let entry = &app.entries[app.seen_paths_lower[&path.to_lowercase()]];
                let activity = entry.usn_activity.as_ref().expect(path);
                assert!(activity.was_deleted, "{path}: {activity:?}");
                assert!(entry.replace_types.contains(&ReplaceType::Delete), "{path}");
                println!(
                    "Visible with Clean noise: {} ({}, {} USN actions)",
                    entry.path,
                    entry.display_type_label(),
                    activity.action_count
                );
            }

            let replacement_path = paths[3].to_lowercase();
            let findings = &report.by_full_path[&replacement_path];
            let replacement = findings
                .iter()
                .map(|&i| &report.findings[i])
                .find(|f| f.replace_type == ReplaceType::Explorer)
                .expect("missing live Explorer finding");
            let deletion = findings
                .iter()
                .map(|&i| &report.findings[i])
                .find(|f| f.replace_type == ReplaceType::Delete)
                .expect("missing replacement's Delete finding");
            assert_eq!(replacement.before_file_ref, Some(deletion.after_file_ref));
            let activity = app.entries[app.seen_paths_lower[&replacement_path]]
                .usn_activity
                .as_ref()
                .unwrap();
            assert!(
                activity.was_deleted && activity.rename_count > 0 && activity.action_count >= 3
            );
            assert_ne!(replacement.after_file_ref, deletion.after_file_ref);
            assert!(
                replacement
                    .details()
                    .contains(incoming.file_name().unwrap().to_str().unwrap())
            );
            println!(
                "Matched Explorer and Delete at {}. Old FileID=0x{:X}, new FileID=0x{:X}",
                replacement.display_location(),
                deletion.after_file_ref,
                replacement.after_file_ref
            );

            let history = query_file_usn_history(paths[2], window, &AtomicBool::new(false));
            assert!(history.error.is_none(), "{:?}", history.error);
            assert_eq!(
                history
                    .events
                    .iter()
                    .filter(|e| e.action == HistoryAction::Created)
                    .count(),
                1
            );
            let moved = history
                .events
                .iter()
                .find(|e| e.action == HistoryAction::MovedAndRenamed)
                .expect("missing live move and rename");
            let deleted = history
                .events
                .iter()
                .find(|e| e.action == HistoryAction::Deleted)
                .expect("missing live history deletion");
            assert_eq!(moved.file_ref, deleted.file_ref);
            assert!(moved.usn < deleted.usn);
            assert_eq!(
                moved.old_name.as_deref(),
                previous_name.file_name().and_then(|name| name.to_str())
            );
            print!("{}", history.format_clipboard());
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires an elevated Windows process and an active NTFS USN journal"]
    fn live_ntfs_usn_copy_and_type() {
        use crate::usn_replace::query_file_usn_history;
        use std::{
            fs::{self, OpenOptions},
            io::Write,
            os::windows::process::CommandExt,
            process::Command,
            time::{Duration, SystemTime, UNIX_EPOCH},
        };

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "paths-parser-usn-writes-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        let fixtures = [
            format!("Cache_Data\\live-usn-copy-script-{unique}.cmd"),
            format!("Cache_Data\\live-usn-type-script-{unique}.log"),
            format!("Cache_Data\\live-usn-copy-settings-{unique}.json"),
            format!("Cache_Data\\live-usn-type-log-{unique}.log"),
            format!("Cache_Data\\live-usn-append-log-{unique}.log"),
        ];
        let files = fixtures.each_ref().map(|name| root.join(name));
        let dump = root.join("dump.txt");
        let source_script = root.join(r"Source\fixture.cmd");
        let source_json = root.join(r"Source\fixture.json");
        let source_log = root.join(r"Source\fixture.log");
        let fixture = LiveUsnFixture {
            root,
            files: files
                .iter()
                .chain([&dump, &source_script, &source_json, &source_log])
                .cloned()
                .collect(),
        };
        fs::create_dir(fixture.root.join("Cache_Data")).unwrap();
        fs::create_dir(fixture.root.join("Source")).unwrap();

        let script = b"@echo off\r\nrem harmless test fixture only\r\n";
        let json = b"{\"status\":\"cache refreshed\",\"entries\":[1,2,3]}\r\n";
        let log =
            b"2026-01-01 09:00:00 INFO routine cache data\r\n2026-01-01 09:00:01 INFO ready\r\n";
        fs::write(&source_script, script).unwrap();
        fs::write(&source_json, json).unwrap();
        fs::write(&source_log, log).unwrap();
        for (path, initial) in files.iter().zip([
            b"@echo off\r\n".as_slice(),
            b"@echo off\r\n".as_slice(),
            b"{}\r\n".as_slice(),
            log.as_slice(),
            log.as_slice(),
        ]) {
            fs::write(path, initial).unwrap();
        }

        std::thread::sleep(Duration::from_secs(16));
        let cmd = |args: &str| {
            let output = Command::new("cmd.exe")
                .raw_arg(args)
                .current_dir(&fixture.root)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        let writes = [
            format!(r"/D /C copy /B /Y Source\fixture.cmd {}", fixtures[0]),
            format!(r"/D /C type Source\fixture.cmd > {}", fixtures[1]),
            format!(r"/D /C copy /B /Y Source\fixture.json {}", fixtures[2]),
            format!(r"/D /C type Source\fixture.log > {}", fixtures[3]),
        ];
        for operation in &writes {
            cmd(operation);
        }
        OpenOptions::new()
            .append(true)
            .open(&files[4])
            .unwrap()
            .write_all(log)
            .unwrap();
        for (path, expected) in files.iter().zip([script.as_slice(), script, json, log]) {
            assert_eq!(fs::read(path).unwrap(), expected);
        }

        let paths = files.each_ref().map(|path| path.to_str().unwrap());
        fs::write(&dump, paths.join("\n")).unwrap();
        let ctx = egui::Context::default();
        let mut app = PathsParserApp::new();
        app.clean_noise = true;
        app.usn_include_deletes = false;
        app.usn_strict_matching = true;
        app.usn_window = UsnTimeWindow::SinceBoot;
        app.start_scan_file(&dump, &ctx);
        wait_for(&mut app, &ctx, |app| {
            !app.path_scanning && app.usn_activity_cancel.is_none()
        });
        assert_eq!(app.entries.len(), files.len());
        for (window, strict) in [
            (UsnTimeWindow::SinceBoot, true),
            (UsnTimeWindow::FullJournal, true),
            (UsnTimeWindow::FullJournal, false),
        ] {
            if app.usn_strict_matching != strict {
                app.usn_strict_matching = strict;
                app.invalidate_replace_scan();
            }
            app.set_usn_window(window, &ctx);
            app.start_usn_scan(&ctx);
            wait_for(&mut app, &ctx, |app| {
                !app.usn_scanning && app.usn_activity_cancel.is_none()
            });
            let report = app.usn_report.as_ref().unwrap();
            assert_eq!(report.window, window);
            assert!(report.drive_errors.is_empty(), "{:?}", report.drive_errors);
            println!(
                "{} USN scan read {} records (Strict matching: {strict})",
                window.label(),
                report.total_usn_records
            );
            for path in paths {
                let full_path = path.to_lowercase();
                let entry = &app.entries[app.seen_paths_lower[&full_path]];
                println!(
                    "{} [{}]: {:?}",
                    entry.path,
                    entry.display_type_label(),
                    entry.replace_types
                );
                for idx in report.by_full_path.get(&full_path).into_iter().flatten() {
                    let finding = &report.findings[*idx];
                    assert_eq!(finding.before_file_ref, Some(finding.after_file_ref));
                    println!(
                        "{} matched file ID 0x{:X}, USN {}",
                        finding.replace_type.as_str(),
                        finding.after_file_ref,
                        finding.usn
                    );
                }
            }
            for (path, expected) in paths.into_iter().zip([
                Some(ReplaceType::Copy),
                Some(ReplaceType::Type),
                None,
                None,
                None,
            ]) {
                let entry = &app.entries[app.seen_paths_lower[&path.to_lowercase()]];
                assert!(
                    entry.usn_activity.is_some(),
                    "missing journal activity for {path}"
                );
                let history = query_file_usn_history(path, window, &AtomicBool::new(false));
                assert!(history.error.is_none(), "{:?}", history.error);
                assert!(
                    history.events.iter().any(|e| matches!(
                        e.action,
                        HistoryAction::Overwritten | HistoryAction::Modified
                    )),
                    "{path}: {:?}",
                    history.events
                );
                let actual = entry.replace_types.as_slice();
                assert_eq!(
                    actual,
                    expected.as_slice(),
                    "{path}\n{}",
                    history.format_clipboard()
                );
                assert_eq!(entry.is_temp_or_cache_noise(), expected.is_none(), "{path}");
            }
        }

        for (operation, path) in writes.iter().zip(&files) {
            cmd(operation);
            fs::remove_file(path).unwrap();
        }
        fs::remove_file(&files[4]).unwrap();

        app.usn_include_deletes = true;
        app.usn_strict_matching = true;
        app.usn_window = UsnTimeWindow::SinceBoot;
        app.start_scan_file(&dump, &ctx);
        wait_for(&mut app, &ctx, |app| {
            !app.path_scanning && app.usn_activity_cancel.is_none()
        });
        app.set_file_filter(FileFilter::Deleted);
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices.len(), files.len());
        assert!(app.clean_noise);

        for (window, strict) in [
            (UsnTimeWindow::SinceBoot, true),
            (UsnTimeWindow::FullJournal, true),
            (UsnTimeWindow::FullJournal, false),
        ] {
            if app.usn_strict_matching != strict {
                app.usn_strict_matching = strict;
                app.invalidate_replace_scan();
            }
            app.set_usn_window(window, &ctx);
            app.start_usn_scan(&ctx);
            wait_for(&mut app, &ctx, |app| {
                !app.usn_scanning && app.usn_activity_cancel.is_none()
            });
            let report = app.usn_report.as_ref().unwrap();
            assert_eq!(report.window, window);
            assert!(report.drive_errors.is_empty(), "{:?}", report.drive_errors);
            app.rebuild_filtered();
            assert_eq!(app.filtered_indices.len(), paths.len());
            println!(
                "{} after actual deletion (Strict matching: {strict})",
                window.label()
            );
            for (index, path) in paths.into_iter().enumerate() {
                let entry_index = app.seen_paths_lower[&path.to_lowercase()];
                let entry = &app.entries[entry_index];
                assert!(app.filtered_indices.contains(&entry_index), "{path}");
                assert_eq!(entry.display_type_label(), "Deleted");
                assert!(!entry.is_temp_or_cache_noise());
                assert!(
                    entry
                        .usn_activity
                        .as_ref()
                        .is_some_and(|usn| usn.was_deleted),
                    "{path}"
                );
                assert!(entry.replace_types.contains(&ReplaceType::Delete), "{path}");
                assert_eq!(
                    entry.replace_types.contains(&ReplaceType::Copy),
                    matches!(index, 0 | 2),
                    "{path}"
                );
                assert_eq!(
                    entry.replace_types.contains(&ReplaceType::Type),
                    !strict && matches!(index, 1 | 3),
                    "{path}"
                );

                let history = query_file_usn_history(path, window, &AtomicBool::new(false));
                assert!(history.error.is_none(), "{:?}", history.error);
                let expected_write = if index < writes.len() {
                    HistoryAction::Overwritten
                } else {
                    HistoryAction::Modified
                };
                let write = history
                    .events
                    .iter()
                    .rfind(|event| event.action == expected_write)
                    .unwrap_or_else(|| {
                        panic!("missing write for {path}\n{}", history.format_clipboard())
                    });
                let deletion = history
                    .events
                    .iter()
                    .find(|event| event.action == HistoryAction::Deleted)
                    .unwrap_or_else(|| {
                        panic!(
                            "missing deletion for {path}\n{}",
                            history.format_clipboard()
                        )
                    });
                assert_eq!(write.file_ref, deletion.file_ref);
                assert!(write.usn < deletion.usn);
                println!(
                    "{} [Deleted] {:?} | {} USN {} -> DELETED USN {} | FileID 0x{:X}",
                    entry.path,
                    entry.replace_types,
                    expected_write.label(),
                    write.usn,
                    deletion.usn,
                    write.file_ref
                );
            }
        }
    }

    #[test]
    fn ignore_folders_hides_folder_streams_and_counts_only_visible_rows() {
        let mut app = PathsParserApp::new();
        let mut folder = crate::scanner::test_entry(r"C:\Temp\folder");
        folder.exists = true;
        folder.is_directory = true;
        folder.kind = FileKind::Directory;
        folder.signature = SignatureStatus::NotMz;
        folder.ads_streams.push(crate::pe_sig::AdsStreamInfo {
            name: ":evidence".to_string(),
            size: 2,
            is_mz: true,
        });
        folder.yara_hits.push("FolderStream".to_string());
        app.entries.push(folder);
        app.entries
            .push(crate::scanner::test_entry(r"C:\Temp\file.exe"));

        app.recompute_counts();
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [1]);
        assert_eq!((app.count_visible_total, app.count_yara), (1, 0));
        app.ignore_folders = false;
        app.type_filter = TypeFilter::Folders;
        app.recompute_counts();
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [0]);
        assert_eq!((app.count_visible_total, app.count_yara), (2, 1));
    }

    #[test]
    fn streamed_batches_keep_counts_and_parallel_sort_order() {
        let mut app = PathsParserApp::new();
        let ctx = egui::Context::default();
        for batch in 0..4 {
            let entries = (0..4200)
                .map(|i| {
                    crate::scanner::test_entry(&format!(
                        r"C:\Temp\item-{:05}.log",
                        16800 - (batch * 4200 + i)
                    ))
                })
                .collect();
            app.tx.send(ScanEvent::PathsBatch(entries)).unwrap();
            app.poll_events(&ctx);
            assert_eq!(app.count_deleted, (batch + 1) * 4200);
        }
        let mut duplicate = crate::scanner::test_entry(r"C:\TEMP\ITEM-00001.LOG");
        duplicate.occurrences = 2;
        app.tx.send(ScanEvent::PathsBatch(vec![duplicate])).unwrap();
        app.poll_events(&ctx);
        assert_eq!(app.count_deleted, 16800);
        assert_eq!(app.entries.last().unwrap().occurrences, 3);
        app.sort_col = SortColumn::Path;
        app.sort_asc = true;
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices.len(), 16800);
        assert!(app.filtered_indices.iter().copied().eq((0..16800).rev()));
        app.search_query = "ITEM-00001".to_string();
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [16799]);
        app.recompute_counts();
        assert_eq!(app.count_deleted, 16800);
    }

    #[test]
    fn switching_usn_period_drops_cached_and_in_flight_history() {
        let mut app = PathsParserApp::new();
        let ctx = egui::Context::default();
        let path = r"C:\Temp\file.exe".to_string();
        let history = FileUsnHistory {
            target_path: path.clone(),
            window: UsnTimeWindow::SinceBoot,
            primary_file_ref: None,
            events: Vec::new(),
            names_chain: Vec::new(),
            folders_chain: Vec::new(),
            elapsed_ms: 0,
            error: None,
        };
        assert!(history.format_clipboard().contains("Period: Since Boot"));
        app.active_history_req = 1;
        let cached = Arc::new(history.clone());
        app.active_file_history = Some(cached.clone());
        app.history_cache.insert(path.to_lowercase(), cached);
        app.set_usn_window(UsnTimeWindow::FullJournal, &ctx);
        app.tx
            .send(ScanEvent::FileHistoryFinished {
                request_id: 1,
                history,
            })
            .unwrap();
        app.poll_events(&ctx);
        assert!(app.active_file_history.is_none());
        assert!(app.history_cache.is_empty());
        assert_eq!(app.usn_window, UsnTimeWindow::FullJournal);
    }

    #[test]
    fn applying_rules_clears_previous_hits_without_clearing_on_compile_error() {
        let mut app = PathsParserApp::new();
        let mut entry = crate::scanner::test_entry(r"C:\Temp\file.exe");
        entry.yara_hits.push("Old".to_string());
        app.entries.push(entry);
        app.yara_editor_text = "rule Broken { condition: ??? }".to_string();
        assert!(!app.apply_yara_rules());
        assert_eq!(app.entries[0].yara_hits, ["Old"]);
        app.yara_editor_text = "rule New { condition: true }".to_string();
        assert!(app.apply_yara_rules());
        assert!(app.entries[0].yara_hits.is_empty());
        assert_eq!(app.compiled_yara.unwrap().rule_names, ["New"]);
    }

    fn activity(actions: usize, timestamp: i64) -> crate::usn_replace::UsnFileActivity {
        crate::usn_replace::UsnFileActivity {
            last_timestamp_ft: timestamp,
            last_sequence: 0,
            last_timestamp_str: String::new(),
            last_action: String::new(),
            renamed_from: None,
            action_count: actions,
            rename_count: 0,
            was_deleted: false,
            was_browser_download: false,
            extension_changed: false,
            had_executable_name: false,
        }
    }

    #[test]
    fn deleted_usn_sort_keeps_temp_files_without_readable_content() {
        use crate::scanner::test_entry;
        let mut app = PathsParserApp::new();
        let mut temp_log = test_entry(r"C:\Temp\session.log");
        temp_log.usn_activity = Some(activity(500, 300));
        let mut disguised = test_entry(r"C:\Temp\Cache_Data\image.tmp");
        disguised.usn_activity = Some(crate::usn_replace::UsnFileActivity {
            had_executable_name: true,
            ..activity(4, 10)
        });
        let mut other = test_entry(r"C:\Temp\test.exe");
        other.usn_activity = Some(activity(2, 20));
        other.bam_executed_time = Some("BAM timestamp".into());
        app.entries = vec![
            temp_log,
            disguised,
            other,
            test_entry(r"C:\Downloads\unknown.exe"),
        ];
        app.set_file_filter(FileFilter::Deleted);
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [0, 1, 2, 3]);
        app.sort_asc = true;
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [2, 1, 0, 3]);
        app.clean_noise = false;
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [2, 1, 0, 3]);
    }

    #[test]
    fn deleted_view_includes_cache_paths_with_an_active_binary_type_filter() {
        let mut app = PathsParserApp::new();
        app.entries = [
            r"C:\Downloads\example.rar",
            r"C:\Downloads\example.zip",
            r"C:\Downloads\example.dll",
            r"C:\Temp\Cache_Data\index",
            r"C:\Temp\Cache_Data\session.log",
        ]
        .map(crate::scanner::test_entry)
        .to_vec();
        app.entries[0].usn_activity = Some(crate::usn_replace::UsnFileActivity {
            renamed_from: Some("example.dll".to_string()),
            ..activity(1, 10)
        });
        app.entries[4].replace_types.push(ReplaceType::Delete);
        app.type_filter = TypeFilter::Dlls;
        app.set_file_filter(FileFilter::All);
        app.rebuild_filtered();
        assert!(app.filtered_indices.is_empty());

        app.set_file_filter(FileFilter::Deleted);
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices.len(), 5);
        assert!(
            app.entries
                .iter()
                .all(|entry| entry.display_type_label() == "Deleted")
        );
        app.deleted_usn_only = true;
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices, [0, 4]);
        app.set_file_filter(FileFilter::All);
        app.set_file_filter(FileFilter::Deleted);
        app.rebuild_filtered();
        assert_eq!(app.filtered_indices.len(), 5);
    }
}
