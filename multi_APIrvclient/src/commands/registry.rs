use std::path::PathBuf;

#[cfg(any(feature = "reg_read", feature = "reg_live", feature = "reg_analyze", feature = "amcache"))]
use forensic_rs::prelude::*;
#[cfg(any(feature = "reg_read", feature = "reg_analyze", feature = "amcache"))]
use frnsc_hive::reader::HiveRegistryReader;

use crate::secure_write;
use super::CommandContext;

/// Adapts a plain std::fs::File to forensic-rs's VirtualFile trait so a hive
/// can be parsed straight from a file we opened ourselves.
struct SharedHiveFile {
    file: std::fs::File,
    size: u64,
}

impl SharedHiveFile {
    /// Opens a hive file in a way that also works for files Windows keeps
    /// locked. Live forensic targets (like Amcache.hve) are held open by
    /// services that deny FILE_SHARE_DELETE, and Rust's File::open always
    /// requests delete sharing, so that open fails with a sharing violation.
    /// Asking for read/write sharing only gets us in.
    fn open(path: &std::path::Path) -> Result<Self, String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "windows")]
        {
            // FILE_SHARE_READ | FILE_SHARE_WRITE (but not FILE_SHARE_DELETE)
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0x1 | 0x2);
        }
        let file = opts
            .open(path)
            .map_err(|e| format!("Error opening hive file: {}", e))?;
        let size = file
            .metadata()
            .map_err(|e| format!("Error reading hive metadata: {}", e))?
            .len();
        Ok(Self { file, size })
    }
}

impl std::io::Read for SharedHiveFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

impl std::io::Seek for SharedHiveFile {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.file.seek(pos)
    }
}

#[cfg(any(feature = "reg_read", feature = "reg_analyze", feature = "amcache"))]
impl VirtualFile for SharedHiveFile {
    fn metadata(&self) -> ForensicResult<forensic_rs::traits::vfs::VMetadata> {
        Ok(forensic_rs::traits::vfs::VMetadata {
            created: None,
            accessed: None,
            modified: None,
            file_type: forensic_rs::traits::vfs::VFileType::File,
            size: self.size,
        })
    }
}

/// Best-effort name to mount a hive file under. Prefers the hive's internal
/// name from the base block (e.g. "SOFTWARE" or "...\\config\\SYSTEM") and
/// falls back to the file name of the path it was loaded from.
#[cfg(any(feature = "reg_read", feature = "reg_analyze", feature = "amcache"))]
fn hive_mount_name(hive: &frnsc_hive::reader::HiveFiles, path: &str) -> String {
    // file_name is a NUL-padded UTF-16LE buffer.
    let mut units: Vec<u16> = Vec::new();
    for pair in hive.base_block.file_name.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    let name = String::from_utf16_lossy(&units);
    // Keep only the last path component ("...\\config\\SOFTWARE" -> "SOFTWARE").
    let last = name
        .rsplit(|v| v == '\\' || v == '/')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if !last.is_empty() {
        return last;
    }
    std::path::Path::new(path)
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| "analysis_hive".to_string())
}

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "reg_read")]
        "reg_read" => {
            println!("Reading registry HIVE file.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: reg_read <hive_path> <key_path>\0", ctx.encryption_key);
                return true;
            }
            let hive_path = ctx.tokens[1];
            let key_path = ctx.tokens[2..].join(" ");
            let mut reader = HiveRegistryReader::new();
            let hive_path_buf = PathBuf::from(hive_path);
            if !hive_path_buf.exists() {
                let msg = format!("Error: Hive file not found: {}", hive_path);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            let file = match SharedHiveFile::open(std::path::Path::new(hive_path)) {
                Ok(f) => Box::new(f) as Box<dyn VirtualFile>,
                Err(msg) => {
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            let hive = match frnsc_hive::reader::HiveFiles::new(hive_path_buf, file) {
                Ok(h) => h,
                Err(e) => {
                    let msg = format!("Error parsing hive: {:?}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            // Mount the hive under the first component of the key path, the
            // same way Windows mounts it under HKLM. That makes
            // "reg_read <file> SOFTWARE\Microsoft\..." open the keys the
            // operator asked for instead of a "custom_hive" nobody can reach.
            let (mount_name, rest) = match key_path
                .split_once(|v| v == '\\' || v == '/')
            {
                Some((name, rest)) => (name, Some(rest)),
                None => (key_path.as_str(), None),
            };
            reader.add_other(mount_name, hive);
            let root = match reader.open_key(RegHiveKey::Hkey(0), mount_name) {
                Ok(k) => k,
                Err(e) => {
                    let msg = format!("Error opening key '{}': {:?}", key_path, e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            let key = match rest {
                Some(rest) if !rest.is_empty() => match reader.open_key(root, rest) {
                    Ok(k) => k,
                    Err(e) => {
                        let msg = format!("Error opening key '{}': {:?}", key_path, e);
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                },
                _ => root,
            };
            let mut output = Vec::new();
            output.push(format!("=== Registry Key: {} ===", key_path));
            if let Ok(values) = reader.enumerate_values(key) {
                for value_name in &values {
                    if let Ok(value) = reader.read_value(key, value_name) {
                        output.push(format!("{} = {:?}", value_name, value));
                    }
                }
            }
            if let Ok(subkeys) = reader.enumerate_keys(key) {
                if !subkeys.is_empty() {
                    output.push(String::new());
                    output.push("--- Subkeys ---".to_string());
                    for subkey in &subkeys {
                        output.push(format!("  {}/", subkey));
                    }
                }
            }
            reader.close_key(key);
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "reg_live")]
        "reg_live" => {
            #[cfg(target_os = "windows")]
            {
                println!("Reading live Windows registry.");
                if ctx.tokens.len() < 2 {
                    let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: reg_live <key_path>\0", ctx.encryption_key);
                    return true;
                }
                let key_path = ctx.tokens[1..].join(" ");
                let mut registry = frnsc_liveregistry_rs::LiveRegistryReader::new();
                let key = match registry.open_key(HKLM, &key_path) {
                    Ok(k) => k,
                    Err(e) => {
                        let msg = format!("Error opening key '{}': {:?}", key_path, e);
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                };
                let mut output = Vec::new();
                output.push(format!("=== Live Registry: {} ===", key_path));
                if let Ok(values) = registry.enumerate_values(key) {
                    for value_name in &values {
                        if let Ok(value) = registry.read_value(key, value_name) {
                            output.push(format!("{} = {:?}", value_name, value));
                        }
                    }
                }
                if let Ok(subkeys) = registry.enumerate_keys(key) {
                    if !subkeys.is_empty() {
                        output.push(String::new());
                        output.push("--- Subkeys ---".to_string());
                        for subkey in &subkeys {
                            output.push(format!("  {}/", subkey));
                        }
                    }
                }
                registry.close_key(key);
                let result = output.join("\n");
                let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = secure_write(ctx.tcpstream_write, b"Error: reg_live is only supported on Windows.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "reg_analyze")]
        "reg_analyze" => {
            #[cfg(target_os = "windows")]
            {
                println!("Analyzing registry for evidences.");
                if ctx.tokens.len() < 2 {
                    let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: reg_analyze <hive_path>\0", ctx.encryption_key);
                    return true;
                }
                let hive_path = ctx.tokens[1];
                let mut reader = HiveRegistryReader::new();
                let hive_path_buf = PathBuf::from(hive_path);
                if !hive_path_buf.exists() {
                    let msg = format!("Error: Hive file not found: {}", hive_path);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
                let file = match SharedHiveFile::open(std::path::Path::new(hive_path)) {
                    Ok(f) => Box::new(f) as Box<dyn VirtualFile>,
                    Err(msg) => {
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                };
                let hive = match frnsc_hive::reader::HiveFiles::new(hive_path_buf, file) {
                    Ok(h) => h,
                    Err(e) => {
                        let msg = format!("Error parsing hive: {:?}", e);
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                };
                // Mount under the hive's own name (from its base block) so the
                // analysis walks the real keys instead of an unreachable alias.
                let mount_name = hive_mount_name(&hive, hive_path);
                reader.add_other(&mount_name, hive);
                let root = match reader.open_key(RegHiveKey::Hkey(0), &mount_name) {
                    Ok(k) => k,
                    Err(e) => {
                        let msg = format!("Error opening hive root: {:?}", e);
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                };
                let mut output = Vec::new();
                output.push(format!("=== Registry Analysis: {} ===", hive_path));
                match reader.enumerate_keys(root) {
                    Ok(keys) => {
                        output.push(format!("Top-level keys: {}", keys.len()));
                        for key in &keys {
                            output.push(format!("  {}", key));
                        }
                    }
                    Err(e) => {
                        output.push(format!("Error listing keys: {:?}", e));
                    }
                }
                match reader.enumerate_values(root) {
                    Ok(values) => {
                        output.push(format!("\nRoot values: {}", values.len()));
                        for val in &values {
                            output.push(format!("  {}", val));
                        }
                    }
                    Err(e) => {
                        output.push(format!("Error listing values: {:?}", e));
                    }
                }
                let result = output.join("\n");
                let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = secure_write(ctx.tcpstream_write, b"Error: reg_analyze is only supported on Windows.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "amcache")]
        "amcache" => {
            #[cfg(target_os = "windows")]
            {
                println!("Parsing Amcache.hve.");
                let hive_path = if ctx.tokens.len() > 1 {
                    ctx.tokens[1]
                } else {
                    r"C:\Windows\AppCompat\Programs\Amcache.hve"
                };
                let mut reader = HiveRegistryReader::new();
                let hive_path_buf = PathBuf::from(hive_path);
                if !hive_path_buf.exists() {
                    let msg = format!("Error: Amcache.hve not found at {}", hive_path);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
                // Open without FILE_SHARE_DELETE so a live Amcache.hve held by
                // a Windows service can still be read (see SharedHiveFile).
                let file = match SharedHiveFile::open(std::path::Path::new(hive_path)) {
                    Ok(f) => Box::new(f) as Box<dyn VirtualFile>,
                    Err(msg) => {
                        // A sharing violation usually means a Windows service
                        // holds the live hive: tell the operator how to get it.
                        let mut msg = msg.replace("hive file", "Amcache hive");
                        if msg.contains("being used by another process") || msg.contains("os error 32") {
                            msg.push_str(" - the live hive is locked by a Windows service; copy it first (e.g. via Volume Shadow Copy) and pass the copy path as the argument");
                        }
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                };
                let hive = match frnsc_hive::reader::HiveFiles::new(hive_path_buf, file) {
                    Ok(h) => h,
                    Err(e) => {
                        let msg = format!("Error parsing Amcache hive: {:?}", e);
                        let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        return true;
                    }
                };
                reader.add_other("Amcache", hive);
                let mut amcache = frnsc_amcache::amcache::AmCache { reader };
                let mut output = Vec::new();
                output.push("=== Amcache Analysis ===".to_string());
                if let Ok(files) = amcache.application_files() {
                    // The amcache API hands back iterator structs, so collect into
                    // a Vec first: that way we can count them and list a sample.
                    let files: Vec<_> = files.collect();
                    output.push(format!("\n--- Application Files ({}) ---", files.len()));
                    for f in files.iter().take(100) {
                        output.push(format!("  {} | v{} | {} | {}",
                            f.path, f.product_version, f.publisher, f.timestamp));
                    }
                }
                if let Ok(drivers) = amcache.driver_binaries() {
                    // Same as above: collect the iterator so we can count the entries.
                    let drivers: Vec<_> = drivers.collect();
                    output.push(format!("\n--- Driver Binaries ({}) ---", drivers.len()));
                    for d in drivers.iter().take(50) {
                        output.push(format!("  {} | v{} | {} | signed={}",
                            d.driver_name, d.driver_version, d.driver_company, d.driver_signed));
                    }
                }
                if let Ok(pkgs) = amcache.driver_package() {
                    // Same as above: collect the iterator so we can count the entries.
                    let pkgs: Vec<_> = pkgs.collect();
                    output.push(format!("\n--- Driver Packages ({}) ---", pkgs.len()));
                    for p in pkgs.iter().take(50) {
                        output.push(format!("  {} | {} | {} | {}",
                            p.class, p.provider, p.directory, p.inf));
                    }
                }
                let result = output.join("\n");
                let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = secure_write(ctx.tcpstream_write, b"Error: amcache is only supported on Windows.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "prefetch")]
        "prefetch" => {
            #[cfg(target_os = "windows")]
            {
                println!("Parsing Prefetch files.");
                let dir_path = if ctx.tokens.len() > 1 {
                    ctx.tokens[1]
                } else {
                    r"C:\Windows\Prefetch"
                };
                let mut output = Vec::new();
                output.push(format!("=== Prefetch Analysis: {} ===", dir_path));
                let prefetch_dir = std::path::Path::new(dir_path);
                if !prefetch_dir.exists() {
                    let msg = format!("Error: Prefetch directory not found at {}", dir_path);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
                let mut sys = sysinfo::System::new_all();
                sys.refresh_all();
                match std::fs::read_dir(prefetch_dir) {
                    Ok(entries) => {
                        let mut count = 0;
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if path.extension().map(|e| e == "pf").unwrap_or(false) {
                                let filename = path.file_name().unwrap().to_string_lossy().to_string();
                                output.push(format!("  {}", filename));
                                count += 1;
                                if count >= 100 {
                                    output.push("  ... (showing first 100)".to_string());
                                    break;
                                }
                            }
                        }
                        if count == 0 {
                            output.push("  No .pf files found".to_string());
                        }
                    }
                    Err(e) => {
                        output.push(format!("  Error reading directory: {}", e));
                    }
                }
                let result = output.join("\n");
                let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = secure_write(ctx.tcpstream_write, b"Error: prefetch is only supported on Windows.\0", ctx.encryption_key);
            }
            true
        }

        _ => false,
    }
}