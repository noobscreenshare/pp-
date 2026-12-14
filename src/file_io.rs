use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Mutex;

#[cfg(windows)]
pub fn system_windows_directory() -> Option<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut buffer = [0; 512];
    let len =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    (len > 0 && len < buffer.len()).then(|| OsString::from_wide(&buffer[..len]).into())
}

pub fn with_file_snapshot<T>(
    mut file: &File,
    max_bytes: u64,
    inspect: impl FnOnce(&[u8]) -> T,
) -> io::Result<Option<T>> {
    const PARALLEL_FILE_LIMIT: u64 = 8 * 1024 * 1024;
    static LARGE_FILE: Mutex<()> = Mutex::new(());

    let len = file.metadata()?.len();
    if len > max_bytes {
        return Ok(None);
    }

    let _guard = (len > PARALLEL_FILE_LIMIT)
        .then(|| LARGE_FILE.lock().unwrap_or_else(|error| error.into_inner()));
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(io::Error::other("File size changed during scanning"));
    }
    Ok(Some(inspect(&bytes)))
}
