use crate::bam::load_bam_executions;
use crate::file_format::{FileFormat, extension};
use crate::parser::{
    ParsedPathItem, detect_unicode_spoofing, parse_path_items_from_file,
    resolve_real_windows_casing,
};
use crate::pe_sig::{
    AdsStreamInfo, CatalogContext, FileKind, PePackingInfo, PresenceReason, SignatureResult,
    SignatureStatus, ZoneOriginInfo, inspect_file_header_ex, verify_signature,
};
use crate::strings_extractor::{FileStringsReport, extract_file_strings};
use crate::usn_replace::{
    FileUsnHistory, ReplaceType, UsnActivityReport, UsnFileActivity, UsnScanOptions, UsnScanReport,
    UsnTimeWindow, query_file_usn_history, scan_dump_usn_activity, scan_usn_replacements,
};
use crate::yara_engine::{CompiledYara, collect_files_in_directory, scan_file_with_scanner};
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ScannedEntry {
    pub path: String,
    pub path_lower: String,
    pub filename_lower: String,
    pub raw_as_written: Option<String>,
    pub occurrences: usize,
    pub exists: bool,
    pub is_directory: bool,
    pub presence: PresenceReason,
    pub kind: FileKind,
    pub file_size: u64,
    pub modified_time: Option<String>,
    pub entropy: Option<f32>,
    pub sha256: Option<String>,
    pub signature: SignatureStatus,
    pub signer: Option<String>,
    pub thumbprint_sha1: Option<String>,
    pub extension_mismatch: Option<String>,
    pub damaged_pe_detail: Option<String>,
    pub packing: Option<PePackingInfo>,
    pub unicode_spoof: Option<String>,
    pub ads_streams: Vec<AdsStreamInfo>,
    pub zone_origin: Option<ZoneOriginInfo>,
    pub bam_executed_time: Option<String>,
    pub usn_activity: Option<UsnFileActivity>,
    pub yara_hits: Vec<String>,
    pub yara_incomplete: bool,
    pub replace_types: Vec<ReplaceType>,
}

const AUTOMATED_CACHE_OR_BUILD_SUBPATHS: &[&str] = &[
    "\\target\\debug\\deps\\",
    "\\target\\release\\deps\\",
    "\\target\\debug\\incremental\\",
    "\\target\\release\\incremental\\",
    "\\target\\debug\\build\\",
    "\\target\\release\\build\\",
    "\\.cargo\\registry\\",
    "\\node_modules\\",
    "\\__pycache__\\",
    "\\gpucache\\",
    "\\code cache\\",
    "\\dawncache\\",
    "\\grshadercache\\",
    "\\shadercache\\",
    "\\d3dscache\\",
    "\\crashpad\\",
    "\\cache_data\\",
    "\\service worker\\cachestorage\\",
    "\\inetcache\\",
    "\\cryptneturlcache\\",
    "\\ebwebview\\",
    "\\windows\\winsxs\\temp\\",
    "\\windows\\softwaredistribution\\",
    "\\windows\\assembly\\temp\\",
    "\\microsoft\\windows\\wer\\",
];

fn is_temp_path(path_lower: &str) -> bool {
    static USER_TEMP: OnceLock<Option<String>> = OnceLock::new();
    path_lower.contains("\\temp\\")
        || USER_TEMP
            .get_or_init(|| {
                let temp = std::env::temp_dir();
                let normalized = temp.to_str()?.replace('/', "\\").to_lowercase();
                let prefix = normalized.trim_end_matches('\\');
                (!prefix.is_empty()).then(|| format!("{prefix}\\"))
            })
            .as_deref()
            .is_some_and(|temp| path_lower.starts_with(temp))
}

impl ScannedEntry {
    pub fn has_yara(&self) -> bool {
        !self.yara_hits.is_empty()
    }

    pub fn has_replace(&self) -> bool {
        self.replace_types.iter().any(|kind| kind.needs_review())
    }

    pub fn has_history_evidence(&self) -> bool {
        self.usn_activity.is_some()
            || self.bam_executed_time.is_some()
            || !self.replace_types.is_empty()
    }

    pub fn has_hidden_ads(&self) -> bool {
        !self.ads_streams.is_empty()
    }

    pub fn is_suspicious_packed(&self) -> bool {
        self.signature != SignatureStatus::Signed && self.is_packed()
    }

    pub fn packer_verdict(&self) -> Option<&str> {
        self.packing
            .as_ref()
            .and_then(|p| p.verdict_short.as_deref())
    }

    pub fn usn_action_count(&self) -> usize {
        self.usn_activity
            .as_ref()
            .map(|u| u.action_count)
            .unwrap_or(0)
    }

    pub fn usn_last_timestamp(&self) -> i64 {
        self.usn_activity
            .as_ref()
            .map_or(0, |u| u.last_timestamp_ft)
    }

    pub fn is_packed(&self) -> bool {
        self.packing.as_ref().is_some_and(|p| p.is_packed)
    }

    pub fn display_type_label(&self) -> &'static str {
        self.kind.as_str()
    }

    pub fn is_temp_or_cache_noise(&self) -> bool {
        self.replace_types.is_empty() && self.is_confirmed_routine_data()
    }

    pub(crate) fn cargo_metadata_candidate(&self) -> bool {
        self.exists
            && self.path_lower.ends_with(".rmeta")
            && matches!(
                self.kind,
                FileKind::Recognized(FileFormat::Empty | FileFormat::RustMetadata)
            )
            && !self.has_yara()
            && !self.yara_incomplete
            && self.ads_streams.is_empty()
            && self.zone_origin.is_none()
            && self.bam_executed_time.is_none()
            && self.unicode_spoof.is_none()
            && self.damaged_pe_detail.is_none()
            && !self.is_packed()
            && !self
                .usn_activity
                .as_ref()
                .is_some_and(|a| a.had_executable_name || a.was_browser_download)
    }

    pub fn is_confirmed_routine_data(&self) -> bool {
        if !self.exists
            || self.is_directory
            || self.kind.has_active_content()
            || self.has_yara()
            || self.yara_incomplete
            || self.is_packed()
            || self.bam_executed_time.is_some()
            || self.extension_mismatch.is_some()
            || self.damaged_pe_detail.is_some()
            || self.has_hidden_ads()
            || self.zone_origin.is_some()
            || self.unicode_spoof.is_some()
        {
            return false;
        }
        if self.usn_activity.as_ref().is_some_and(|usn| {
            usn.was_deleted
                || usn.extension_changed
                || usn.had_executable_name
                || usn.was_browser_download
        }) {
            return false;
        }

        matches_routine_file_format(&self.path_lower, &self.filename_lower, self.kind)
    }
}

fn matches_routine_file_format(path_lower: &str, filename_lower: &str, kind: FileKind) -> bool {
    let FileKind::Recognized(format) = kind else {
        return false;
    };
    let ext = extension(filename_lower);
    if format.is_build_artifact() {
        return format.accepts_extension(ext);
    }
    if format == FileFormat::ChromiumIndex {
        return filename_lower == "index"
            && (path_lower.contains("\\cache\\") || path_lower.contains("\\cache_data\\"));
    }
    let in_cache = AUTOMATED_CACHE_OR_BUILD_SUBPATHS
        .iter()
        .any(|sub| path_lower.contains(sub));
    if !in_cache && !is_temp_path(path_lower) {
        return false;
    }
    match format {
        FileFormat::Empty => matches!(ext, "tmp" | "temp" | "log" | "lock" | "cache"),
        FileFormat::Json | FileFormat::Log => format.accepts_extension(ext),
        FileFormat::Sqlite => in_cache && format.accepts_extension(ext),
        _ => false,
    }
}

#[cfg(windows)]
pub(crate) fn matches_current_routine_contents(path: &str, path_lower: &str) -> bool {
    let header = crate::pe_sig::routine_header(path);
    header.exists
        && header.extension_mismatch.is_none()
        && header.ads_streams.is_empty()
        && header.zone_origin.is_none()
        && matches_routine_file_format(path_lower, extract_filename(path_lower), header.kind)
}

#[derive(Clone)]
pub struct ScanConfig {
    pub yara_scan_signed: bool,
    pub yara: Option<Arc<CompiledYara>>,
}

pub enum ScanEvent {
    FolderSkipped(usize),
    PathsLoaded {
        source: String,
        total: usize,
    },
    PathsBatch(Vec<ScannedEntry>),
    PathsFinished {
        elapsed_ms: u128,
        cancelled: bool,
        yara_errors: usize,
    },
    UsnActivityEnriched {
        request_id: u64,
        report: UsnActivityReport,
    },
    YaraRescanFinished {
        updates: Vec<(usize, Vec<String>, bool)>,
        elapsed_ms: u128,
        cancelled: bool,
        yara_errors: usize,
    },
    UsnFinished {
        request_id: u64,
        report: UsnScanReport,
        cancelled: bool,
    },
    FileHistoryFinished {
        request_id: u64,
        history: FileUsnHistory,
    },
    FileStringsFinished {
        request_id: u64,
        report: FileStringsReport,
    },
    Error(String),
}

pub struct ScanProgress {
    pub processed: Arc<AtomicUsize>,
    pub total: Arc<AtomicUsize>,
    pub cancel: Arc<AtomicBool>,
}

impl ScanProgress {
    pub fn new() -> Self {
        Self {
            processed: Arc::new(AtomicUsize::new(0)),
            total: Arc::new(AtomicUsize::new(0)),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn reset(&self, total: usize) {
        self.processed.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.cancel.store(false, Ordering::Relaxed);
    }

    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn extract_filename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

thread_local! {
    static CATALOG: CatalogContext = CatalogContext::new();
}

fn run_path_scan(
    source_label: String,
    items: Vec<ParsedPathItem>,
    config: ScanConfig,
    progress: Arc<ScanProgress>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    let total = items.len();
    progress.total.store(total, Ordering::Relaxed);

    let started = Instant::now();
    let _ = tx.send(ScanEvent::PathsLoaded {
        source: source_label,
        total,
    });
    repaint.request_repaint();

    if progress.cancel.load(Ordering::Relaxed) {
        let _ = tx.send(ScanEvent::PathsFinished {
            elapsed_ms: started.elapsed().as_millis(),
            cancelled: true,
            yara_errors: 0,
        });
        repaint.request_repaint();
        return;
    }

    let bam_executions = load_bam_executions();
    let own_exe_lower = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    let yara_errors = AtomicUsize::new(0);
    let chunk_size = if total > 8192 { 512 } else { 128 };
    let mut items = items.into_iter();
    while !items.as_slice().is_empty() {
        let chunk: Vec<_> = items.by_ref().take(chunk_size).collect();
        if progress.cancel.load(Ordering::Relaxed) {
            break;
        }

        let yara_ref = &config.yara;
        let prog_ref = &progress;
        let own_ref = &own_exe_lower;

        let batch: Vec<ScannedEntry> = chunk
            .into_par_iter()
            .with_min_len(if yara_ref.is_some() { 4 } else { 1 })
            .map_init(
                || yara_ref.as_ref().map(|cy| yara_x::Scanner::new(&cy.rules)),
                |yara_scanner, item| {
                    if prog_ref.cancel.load(Ordering::Relaxed) {
                        return None;
                    }

                    let raw_path = item.normalized;
                    let hdr = inspect_file_header_ex(&raw_path, item.unresolved_device_volume);
                    let resolved = hdr
                        .exists
                        .then(|| resolve_real_windows_casing(&raw_path))
                        .flatten();
                    let (clean_path, raw_as_written) = match resolved {
                        Some(clean) if !clean.eq_ignore_ascii_case(&raw_path) => {
                            (clean, Some(raw_path))
                        }
                        Some(clean) => (clean, item.raw_as_written),
                        None => (raw_path, item.raw_as_written),
                    };
                    let path_lower = clean_path.to_lowercase();
                    let filename_lower = extract_filename(&path_lower).to_owned();
                    let unicode_spoof = detect_unicode_spoofing(&clean_path);

                    let bam_executed_time = if hdr.is_directory {
                        None
                    } else {
                        bam_executions.get(&path_lower).cloned()
                    };

                    let sig = if hdr.exists && hdr.is_mz {
                        CATALOG.with(|catalog| verify_signature(&clean_path, catalog))
                    } else {
                        SignatureResult {
                            status: match hdr.kind {
                                FileKind::Deleted => SignatureStatus::Deleted,
                                FileKind::Unknown => SignatureStatus::Unknown,
                                _ => SignatureStatus::NotMz,
                            },
                            signer: None,
                            thumbprint_sha1: None,
                        }
                    };
                    let (yara_hits, yara_incomplete) = if let Some(scanner) =
                        yara_scanner.as_mut().filter(|_| hdr.exists)
                    {
                        let scan_main = !hdr.is_directory
                            && path_lower != *own_ref
                            && (config.yara_scan_signed || sig.status != SignatureStatus::Signed);
                        scan_yara_targets(
                            scanner,
                            &clean_path,
                            scan_main,
                            hdr.ads_streams.iter().map(|stream| stream.name.as_str()),
                            &yara_errors,
                        )
                    } else {
                        (Vec::new(), false)
                    };
                    prog_ref.processed.fetch_add(1, Ordering::Relaxed);

                    Some(ScannedEntry {
                        path: clean_path,
                        path_lower,
                        filename_lower,
                        raw_as_written,
                        occurrences: item.occurrences,
                        exists: hdr.exists,
                        is_directory: hdr.is_directory,
                        presence: hdr.presence,
                        kind: hdr.kind,
                        file_size: hdr.file_size,
                        modified_time: hdr.modified_time,
                        entropy: hdr.entropy,
                        sha256: hdr.sha256,
                        signature: sig.status,
                        signer: sig.signer,
                        thumbprint_sha1: sig.thumbprint_sha1,
                        extension_mismatch: hdr.extension_mismatch,
                        damaged_pe_detail: hdr.damaged_pe_detail,
                        packing: hdr.packing,
                        unicode_spoof,
                        ads_streams: hdr.ads_streams,
                        zone_origin: hdr.zone_origin,
                        bam_executed_time,
                        usn_activity: None,
                        yara_hits,
                        yara_incomplete,
                        replace_types: Vec::new(),
                    })
                },
            )
            .flatten()
            .collect();

        if !batch.is_empty() {
            let _ = tx.send(ScanEvent::PathsBatch(batch));
            repaint.request_repaint();
        }
    }

    let cancelled = progress.cancel.load(Ordering::Relaxed);
    let _ = tx.send(ScanEvent::PathsFinished {
        elapsed_ms: started.elapsed().as_millis(),
        cancelled,
        yara_errors: yara_errors.into_inner(),
    });
    repaint.request_repaint();
}

pub fn spawn_usn_activity_refresh(
    request_id: u64,
    all_paths_lower: HashSet<String>,
    window: UsnTimeWindow,
    cancel: Arc<AtomicBool>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    std::thread::spawn(move || {
        let report = scan_dump_usn_activity(&all_paths_lower, window, &cancel);
        if !cancel.load(Ordering::Relaxed) {
            let _ = tx.send(ScanEvent::UsnActivityEnriched { request_id, report });
            repaint.request_repaint();
        }
    });
}

pub fn spawn_folder_scan(
    folder_path: PathBuf,
    config: ScanConfig,
    progress: Arc<ScanProgress>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    let label = format!("Folder: {}", folder_path.display());
    std::thread::spawn(move || {
        let started = Instant::now();
        let (items, skipped) = collect_files_in_directory(&folder_path, &progress.cancel);
        if skipped > 0 && !progress.cancel.load(Ordering::Relaxed) {
            let _ = tx.send(ScanEvent::FolderSkipped(skipped));
        }
        if progress.cancel.load(Ordering::Relaxed) {
            let _ = tx.send(ScanEvent::PathsFinished {
                elapsed_ms: started.elapsed().as_millis(),
                cancelled: true,
                yara_errors: 0,
            });
            repaint.request_repaint();
        } else if items.is_empty() {
            let _ = tx.send(ScanEvent::Error(format!(
                "No readable file entries in '{}'. Skipped entries: {skipped}.",
                folder_path.display()
            )));
            repaint.request_repaint();
        } else {
            run_path_scan(label, items, config, progress, tx, repaint);
        }
    });
}

fn scan_yara_targets<'a>(
    scanner: &mut yara_x::Scanner<'_>,
    path: &str,
    scan_main: bool,
    ads_names: impl Iterator<Item = &'a str>,
    errors: &AtomicUsize,
) -> (Vec<String>, bool) {
    let mut incomplete = false;
    let mut hits = Vec::new();
    let mut scan = |target: &str| match scan_file_with_scanner(scanner, target) {
        Ok(matches) => hits.extend(matches),
        Err(()) => {
            incomplete = true;
            errors.fetch_add(1, Ordering::Relaxed);
        }
    };
    if scan_main {
        scan(path);
    }
    for name in ads_names {
        scan(&format!("{path}{name}"));
    }
    hits.sort_unstable();
    hits.dedup();
    (hits, incomplete)
}

pub fn spawn_yara_rescan(
    targets: Vec<(usize, String, bool, Vec<String>)>,
    yara: Arc<CompiledYara>,
    progress: Arc<ScanProgress>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    let total = targets.len();
    progress.reset(total);

    std::thread::spawn(move || {
        let started = Instant::now();
        let own_exe_lower = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        let yara_errors = AtomicUsize::new(0);
        let updates: Vec<(usize, Vec<String>, bool)> = targets
            .par_iter()
            .with_min_len(4)
            .map_init(
                || yara_x::Scanner::new(&yara.rules),
                |scanner, (idx, path, scan_main, ads_names)| {
                    if progress.cancel.load(Ordering::Relaxed) {
                        return (*idx, Vec::new(), true);
                    }
                    let (hits, incomplete) = scan_yara_targets(
                        scanner,
                        path,
                        *scan_main && path.to_lowercase() != own_exe_lower,
                        ads_names.iter().map(String::as_str),
                        &yara_errors,
                    );
                    progress.processed.fetch_add(1, Ordering::Relaxed);
                    (*idx, hits, incomplete)
                },
            )
            .collect();

        let _ = tx.send(ScanEvent::YaraRescanFinished {
            updates,
            elapsed_ms: started.elapsed().as_millis(),
            cancelled: progress.cancel.load(Ordering::Relaxed),
            yara_errors: yara_errors.into_inner(),
        });
        repaint.request_repaint();
    });
}

pub fn spawn_usn_scan(
    request_id: u64,
    options: UsnScanOptions,
    cancel: Arc<AtomicBool>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    cancel.store(false, Ordering::Relaxed);
    std::thread::spawn(move || {
        let report = scan_usn_replacements(options, &cancel);
        let cancelled = cancel.load(Ordering::Relaxed);
        let _ = tx.send(ScanEvent::UsnFinished {
            request_id,
            report,
            cancelled,
        });
        repaint.request_repaint();
    });
}

pub fn spawn_file_history_scan(
    request_id: u64,
    target_path: String,
    window: UsnTimeWindow,
    cancel: Arc<AtomicBool>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    std::thread::spawn(move || {
        let history = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            query_file_usn_history(&target_path, window, &cancel)
        })) {
            Ok(h) => h,
            Err(_) => FileUsnHistory {
                target_path,
                window,
                primary_file_ref: None,
                events: Vec::new(),
                names_chain: Vec::new(),
                folders_chain: Vec::new(),
                elapsed_ms: 0,
                error: Some("Internal error reading file USN history.".to_string()),
            },
        };
        if !cancel.load(Ordering::Relaxed) {
            let _ = tx.send(ScanEvent::FileHistoryFinished {
                request_id,
                history,
            });
            repaint.request_repaint();
        }
    });
}

pub fn spawn_file_strings_scan(
    request_id: u64,
    target_path: String,
    cancel: Arc<AtomicBool>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    std::thread::spawn(move || {
        let report = extract_file_strings(&target_path, &cancel);
        if !cancel.load(Ordering::Relaxed) {
            let _ = tx.send(ScanEvent::FileStringsFinished { request_id, report });
            repaint.request_repaint();
        }
    });
}

pub fn apply_usn_matches(entries: &mut [ScannedEntry], report: &UsnScanReport) {
    for entry in entries.iter_mut() {
        entry.replace_types = report.matches_scanned_path(&entry.path_lower);
    }
}

pub fn load_and_scan_file(
    file_path: &Path,
    config: ScanConfig,
    progress: Arc<ScanProgress>,
    tx: Sender<ScanEvent>,
    repaint: egui::Context,
) {
    let label = file_path.display().to_string();
    let path_buf = file_path.to_path_buf();
    std::thread::spawn(move || {
        let tx_err = tx.clone();
        let repaint_err = repaint.clone();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let started = Instant::now();
            let items = parse_path_items_from_file(&path_buf, &progress.cancel);
            if progress.cancel.load(Ordering::Relaxed) {
                let _ = tx.send(ScanEvent::PathsFinished {
                    elapsed_ms: started.elapsed().as_millis(),
                    cancelled: true,
                    yara_errors: 0,
                });
                repaint.request_repaint();
                return;
            }
            match items {
                Ok(items) => {
                    if items.is_empty() {
                        let _ = tx.send(ScanEvent::Error(format!(
                            "No valid paths found in '{label}'."
                        )));
                        repaint.request_repaint();
                    } else {
                        run_path_scan(label, items, config, progress, tx, repaint);
                    }
                }
                Err(e) => {
                    let _ = tx.send(ScanEvent::Error(e));
                    repaint.request_repaint();
                }
            }
        }));
        if res.is_err() {
            let _ = tx_err.send(ScanEvent::Error(
                "Internal parser error while reading dump file.".to_string(),
            ));
            repaint_err.request_repaint();
        }
    });
}

#[cfg(test)]
pub(crate) fn test_entry(path: &str) -> ScannedEntry {
    ScannedEntry {
        path: path.to_string(),
        path_lower: path.to_lowercase(),
        filename_lower: extract_filename(path).to_lowercase(),
        raw_as_written: None,
        occurrences: 1,
        exists: false,
        is_directory: false,
        presence: PresenceReason::FileDeleted,
        kind: FileKind::Deleted,
        file_size: 0,
        modified_time: None,
        entropy: None,
        sha256: None,
        signature: SignatureStatus::Deleted,
        signer: None,
        thumbprint_sha1: None,
        extension_mismatch: None,
        damaged_pe_detail: None,
        packing: None,
        unicode_spoof: None,
        ads_streams: Vec::new(),
        zone_origin: None,
        bam_executed_time: None,
        usn_activity: None,
        yara_hits: Vec::new(),
        yara_incomplete: false,
        replace_types: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_sig::detect_extension_mismatch;

    #[cfg(windows)]
    #[test]
    fn importing_a_dump_preserves_absent_cache_entries() {
        let unique = format!(
            "paths-parser-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let temp = std::env::temp_dir();
        let dump = temp.join(format!("{unique}.txt"));
        let cache = temp.join(&unique).join("Cache_Data");
        let paths = ["index", "session.log", "data.db", "缓存", "archive.rar"]
            .map(|name| cache.join(name).to_string_lossy().into_owned());
        std::fs::write(&dump, paths.join("\n")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        load_and_scan_file(
            &dump,
            ScanConfig {
                yara_scan_signed: false,
                yara: None,
            },
            Arc::new(ScanProgress::new()),
            tx,
            egui::Context::default(),
        );
        let mut entries = Vec::new();
        let completed = loop {
            match rx.recv_timeout(std::time::Duration::from_secs(20)) {
                Ok(ScanEvent::PathsBatch(batch)) => entries.extend(batch),
                Ok(ScanEvent::PathsFinished {
                    cancelled: false, ..
                }) => break Ok(()),
                Ok(ScanEvent::PathsLoaded { .. }) => {}
                Ok(ScanEvent::Error(error)) => break Err(error),
                _ => break Err("Dump scan did not finish".to_string()),
            }
        };
        std::fs::remove_file(dump).unwrap();
        completed.unwrap();
        assert_eq!(entries.len(), paths.len());
        for entry in entries {
            assert!(
                paths
                    .iter()
                    .any(|path| path.to_lowercase() == entry.path_lower)
            );
            assert_eq!(entry.signature, SignatureStatus::Deleted);
            assert_eq!(entry.kind, FileKind::Deleted);
            assert!(!entry.is_temp_or_cache_noise());
        }
    }

    #[test]
    fn yara_distinguishes_hits_misses_and_incomplete_reads() {
        let rules = crate::yara_engine::compile_custom_rules(
            r#"rule Sample { strings: $a = "alpha" condition: $a }"#,
        )
        .unwrap();
        let mut scanner = yara_x::Scanner::new(&rules.rules);
        let errors = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "yara-check-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let name = path.to_str().unwrap();
        std::fs::File::create_new(&path).unwrap();
        std::fs::write(&path, "alpha").unwrap();
        let hit = scan_yara_targets(&mut scanner, name, true, std::iter::empty(), &errors);
        std::fs::write(&path, "beta").unwrap();
        let miss = scan_yara_targets(&mut scanner, name, true, std::iter::empty(), &errors);
        std::fs::remove_file(&path).unwrap();
        let failed = scan_yara_targets(&mut scanner, name, true, std::iter::empty(), &errors);
        assert_eq!(hit, (vec!["Sample".into()], false));
        assert_eq!(miss, (vec![], false));
        assert_eq!(failed, (vec![], true));
        assert_eq!(errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn hides_only_confirmed_noise_without_detection_evidence() {
        let cache = r"C:\Users\Test\Cache_Data";
        for (name, kind, expected) in [
            ("ordinary.obj", FileKind::Recognized(FileFormat::Coff), true),
            (
                "ordinary.rlib",
                FileKind::Recognized(FileFormat::RustLibrary),
                true,
            ),
            (
                "index",
                FileKind::Recognized(FileFormat::ChromiumIndex),
                true,
            ),
            (
                "settings.json",
                FileKind::Recognized(FileFormat::Json),
                true,
            ),
            ("regular.log", FileKind::Recognized(FileFormat::Log), true),
            ("unknown.obj", FileKind::NonMz, false),
            ("unknown.tmp", FileKind::NonMz, false),
            (
                "other.rlib",
                FileKind::Recognized(FileFormat::Archive),
                false,
            ),
            (
                "archive.obj",
                FileKind::Recognized(FileFormat::SevenZip),
                false,
            ),
            ("program.obj", FileKind::Exe64, false),
            ("library.rlib", FileKind::Dll64, false),
            ("image.rlib", FileKind::Recognized(FileFormat::Png), false),
            ("unavailable.pdb", FileKind::Unknown, false),
            ("missing.log", FileKind::Deleted, false),
        ] {
            let mut entry = test_entry(&format!(r"{cache}\{name}"));
            entry.exists = kind != FileKind::Deleted;
            entry.kind = kind;
            entry.extension_mismatch = detect_extension_mismatch(&entry.path, kind, 4096);
            assert_eq!(entry.is_temp_or_cache_noise(), expected, "{name}");
            entry.yara_hits.push("Indicator".to_string());
            assert!(!entry.is_temp_or_cache_noise(), "{name} with a detection");
            entry.yara_hits.clear();
            entry.yara_incomplete = true;
            assert!(
                !entry.is_temp_or_cache_noise(),
                "{name} with a partial scan"
            );
            entry.yara_incomplete = false;
            entry.replace_types.push(ReplaceType::Delete);
            assert!(
                !entry.is_temp_or_cache_noise(),
                "{name} with a USN deletion"
            );
            assert_eq!(
                entry.is_confirmed_routine_data(),
                expected,
                "{name} on a repeat USN scan"
            );
        }
    }
}
