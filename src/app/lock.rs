use std::fs::{File, OpenOptions};
use std::path::Path;

pub struct DataLock {
    _file: File,
}

pub fn lock_dir(dir: &Path) -> Result<DataLock, String> {
    std::fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("agent.lock"))
        .map_err(|err| err.to_string())?;
    file.try_lock().map_err(|_| {
        "Das Datenverzeichnis wird bereits von einem anderen Prozess geschrieben.".to_string()
    })?;
    Ok(DataLock { _file: file })
}
