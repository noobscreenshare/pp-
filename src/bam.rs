#[cfg(windows)]
use crate::parser::{PathNormalizer, extract_paths_from_line};
#[cfg(windows)]
use crate::usn_replace::format_filetime;
use std::collections::HashMap;

#[cfg(windows)]
pub fn load_bam_executions() -> HashMap<String, String> {
    use crate::pe_sig::to_wide;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, RegCloseKey, RegEnumKeyExW, RegEnumValueW,
        RegOpenKeyExW,
    };

    let mut latest = HashMap::<String, i64>::new();
    let norm = PathNormalizer::new();

    const BAM_ROOTS: &[&str] = &[
        r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        r"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
    ];

    for &root_subkey in BAM_ROOTS {
        let wroot = to_wide(root_subkey);
        let mut h_root: HKEY = ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wroot.as_ptr(), 0, KEY_READ, &mut h_root) }
            != 0
        {
            continue;
        }

        let mut sid_idx: u32 = 0;
        loop {
            let mut sid_buf = [0u16; 256];
            let mut sid_len = sid_buf.len() as u32;
            let res = unsafe {
                RegEnumKeyExW(
                    h_root,
                    sid_idx,
                    sid_buf.as_mut_ptr(),
                    &mut sid_len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if res != 0 {
                break;
            }
            sid_idx += 1;

            let sid_name = String::from_utf16_lossy(&sid_buf[..sid_len as usize]);
            let full_sid_path = to_wide(&format!("{root_subkey}\\{sid_name}"));
            let mut h_sid: HKEY = ptr::null_mut();
            if unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    full_sid_path.as_ptr(),
                    0,
                    KEY_READ,
                    &mut h_sid,
                )
            } != 0
            {
                continue;
            }

            let mut val_idx: u32 = 0;
            let mut name_buf = [0u16; 16_384];
            loop {
                let mut name_len = name_buf.len() as u32;
                let mut data_type: u32 = 0;
                let mut data_buf = [0u8; 64];
                let mut data_len = data_buf.len() as u32;

                let vres = unsafe {
                    RegEnumValueW(
                        h_sid,
                        val_idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        ptr::null(),
                        &mut data_type,
                        data_buf.as_mut_ptr(),
                        &mut data_len,
                    )
                };
                if vres == ERROR_MORE_DATA {
                    val_idx += 1;
                    continue;
                }
                if vres != 0 {
                    break;
                }
                val_idx += 1;

                if data_type == REG_BINARY && data_len >= 8 {
                    let ft = i64::from_le_bytes(data_buf[0..8].try_into().unwrap());
                    if ft <= 0 {
                        continue;
                    }
                    let raw_val_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                    for norm_path in extract_paths_from_line(&raw_val_name, &norm) {
                        latest
                            .entry(norm_path.to_lowercase())
                            .and_modify(|stored| *stored = (*stored).max(ft))
                            .or_insert(ft);
                    }
                }
            }

            unsafe {
                RegCloseKey(h_sid);
            }
        }

        unsafe {
            RegCloseKey(h_root);
        }
    }

    latest
        .into_iter()
        .map(|(path, timestamp)| (path, format_filetime(timestamp)))
        .collect()
}

#[cfg(not(windows))]
pub fn load_bam_executions() -> HashMap<String, String> {
    HashMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bam_loader_runs_cleanly() {
        let _ = load_bam_executions();
    }
}
