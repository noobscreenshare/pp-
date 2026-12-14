use crate::parser::ParsedPathItem;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_YARA_FILE_SIZE: u64 = 256 * 1024 * 1024;

#[derive(Clone)]
pub struct CompiledYara {
    pub rules: Arc<yara_x::Rules>,
    pub rule_names: Vec<String>,
}

pub fn compile_custom_rules(source: &str) -> Result<CompiledYara, String> {
    let trimmed = source.trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return Err("YARA rules text is empty.".to_string());
    }

    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true);
    compiler.enable_includes(false);

    if let Err(err) = compiler.add_source(trimmed) {
        return Err(format!("{err}"));
    }

    let rules = compiler.build();
    let rule_names: Vec<String> = rules.iter().map(|r| r.identifier().to_string()).collect();

    if rule_names.is_empty() {
        return Err("No valid YARA rules were found in the provided text.".to_string());
    }

    Ok(CompiledYara {
        rules: Arc::new(rules),
        rule_names,
    })
}

pub fn scan_file_with_scanner(
    scanner: &mut yara_x::Scanner<'_>,
    path: &str,
) -> Result<Vec<String>, ()> {
    let file = File::open(path).map_err(|_| ())?;
    scanner.set_timeout(std::time::Duration::from_secs(5));
    let hits = crate::file_io::with_file_snapshot(&file, MAX_YARA_FILE_SIZE, |data| {
        scanner
            .scan(data)
            .map(|results| {
                results
                    .matching_rules()
                    .map(|rule| rule.identifier().to_string())
                    .collect()
            })
            .map_err(|_| ())
    })
    .map_err(|_| ())?;
    hits.ok_or(())?
}

pub fn collect_files_in_directory(
    root_dir: &Path,
    cancel: &AtomicBool,
) -> (Vec<ParsedPathItem>, usize) {
    let mut skipped = 0;
    let mut out = Vec::with_capacity(1024);
    let mut stack = vec![root_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            skipped += 1;
            continue;
        };
        for entry_res in read_dir {
            if cancel.load(Ordering::Relaxed) {
                return (out, skipped);
            }
            let Ok(entry) = entry_res else {
                skipped += 1;
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                skipped += 1;
                continue;
            };
            let p = entry.path();
            if ft.is_symlink() {
                skipped += 1;
                continue;
            }
            if ft.is_dir() {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                    if !entry
                        .metadata()
                        .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
                    {
                        skipped += 1;
                        continue;
                    }
                }
                stack.push(p);
            } else if ft.is_file() {
                out.push(ParsedPathItem {
                    normalized: p.to_string_lossy().into_owned(),
                    raw_as_written: None,
                    occurrences: 1,
                    unresolved_device_volume: false,
                });
            }
        }
    }

    (out, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_and_scan_multiple_2_plus_yara_rules() {
        let multi_rules = r#"
import "pe"
import "math"

rule RuleOne_Injection
{
    strings:
        $a = "WriteProcessMemory" ascii wide nocase
    condition:
        $a
}

import "pe"

rule RuleTwo_MinecraftClicker
{
    strings:
        $b = "Butterfly Click" ascii wide nocase
        $c = "vape.gg" ascii wide nocase
    condition:
        any of them
}

rule RuleThree_Unmatched
{
    strings:
        $z = "NEVER_PRESENT_TOKEN_XYZ"
    condition:
        $z
}
"#;
        let compiled = compile_custom_rules(multi_rules).expect("3 rules should compile together");
        assert_eq!(
            compiled.rule_names,
            vec![
                "RuleOne_Injection",
                "RuleTwo_MinecraftClicker",
                "RuleThree_Unmatched"
            ]
        );

        let mut scanner = yara_x::Scanner::new(&compiled.rules);
        let sample_payload = b"loader uses WriteProcessMemory and vape.gg strings";
        let res = scanner.scan(sample_payload).expect("scan ok");
        let hits: Vec<String> = res
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
        assert_eq!(hits, vec!["RuleOne_Injection", "RuleTwo_MinecraftClicker"]);
    }

    #[test]
    fn test_compile_invalid_rule_returns_error() {
        let bad = "rule Broken { condition: ??? }";
        assert!(compile_custom_rules(bad).is_err());
    }
}
