use std::fs;
use std::path::Path;
use std::env;
use std::io::Write;
use std::fs::File;

#[cfg(feature = "triage")]
use zip::write::SimpleFileOptions as ZipFileOptions;
#[cfg(feature = "triage")]
use zip::ZipWriter;
use sysinfo::{Networks, System};

use crate::secure_write;
use super::CommandContext;

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "triage")]
        "triage" => {
            println!("Running forensic triage collection.");
            let output_path = if ctx.tokens.len() > 1 { ctx.tokens[1] } else { "./triage_collection.zip" };
            let zip_file = match File::create(output_path) {
                Ok(f) => f,
                Err(e) => {
                    let msg = format!("Error creating ZIP file: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            let mut zip = ZipWriter::new(zip_file);
            let options = ZipFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(6));
            let mut collected = 0;
            let artifacts: Vec<(&str, &str)> = if cfg!(target_os = "windows") {
                vec![
                    (r"C:\Windows\System32\config\SAM", "Windows/SAM"),
                    (r"C:\Windows\System32\config\SYSTEM", "Windows/SYSTEM"),
                    (r"C:\Windows\System32\config\SOFTWARE", "Windows/SOFTWARE"),
                    (r"C:\Windows\System32\config\SECURITY", "Windows/SECURITY"),
                    (r"C:\Windows\AppCompat\Programs\Amcache.hve", "Windows/Amcache.hve"),
                ]
            } else if cfg!(target_os = "linux") {
                vec![
                    ("/etc/passwd", "Linux/passwd"),
                    ("/etc/shadow", "Linux/shadow"),
                    ("/etc/hosts", "Linux/hosts"),
                    ("/etc/group", "Linux/group"),
                    ("/etc/crontab", "Linux/crontab"),
                ]
            } else {
                vec![
                    ("/etc/hosts", "macOS/hosts"),
                    ("/etc/aliases", "macOS/aliases"),
                ]
            };
            for (src, zip_name) in &artifacts {
                if let Ok(content) = fs::read(src) {
                    if zip.start_file(*zip_name, options).is_ok() {
                        let _ = zip.write_all(&content);
                        collected += 1;
                    }
                }
            }
            if zip.start_file("proclist.txt", options).is_ok() {
                let mut sys = System::new_all();
                sys.refresh_all();
                let mut procs = Vec::new();
                for (pid, process) in sys.processes() {
                    let exe = process.exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "N/A".to_string());
                    procs.push(format!("[{}] {} | {}", pid, process.name().to_string_lossy(), exe));
                }
                let _ = zip.write_all(procs.join("\n").as_bytes());
                collected += 1;
            }
            if zip.start_file("netstats.txt", options).is_ok() {
                let networks = Networks::new_with_refreshed_list();
                let mut stats = Vec::new();
                for (name, data) in &networks {
                    stats.push(format!("{}: RX={}B TX={}B", name, data.total_received(), data.total_transmitted()));
                }
                let _ = zip.write_all(stats.join("\n").as_bytes());
                collected += 1;
            }
            let _ = zip.finish();
            let msg = format!("Triage complete: {} files collected to {}", collected, output_path);
            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
            if let Ok(file_data) = fs::read(output_path) {
                use base64::Engine;
                let b64 = base64::engine::general_purpose::STANDARD.encode(&file_data);
                let filename = std::path::Path::new(output_path)
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_else(|| "triage_collection.zip".to_string());
                let file_msg = format!("FILE_BACK:{}:{}", filename, b64);
                let _ = secure_write(ctx.tcpstream_write, file_msg.as_bytes(), ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "collect")]
        "collect" => {
            println!("Running full forensic collection.");
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let hostname = System::host_name().unwrap_or_else(|| "unknown".to_string());
            let output_dir = if ctx.tokens.len() > 1 {
                ctx.tokens[1].to_string()
            } else {
                format!("triage_{}_{}", hostname, timestamp)
            };
            let _ = fs::create_dir_all(&output_dir);
            let mut collected = 0;
            let mut errors = Vec::new();
            {
                let sysinfo_output = get_sys_info();
                let path = format!("{}/sysinfo.txt", output_dir);
                if let Err(e) = fs::write(&path, sysinfo_output.join("\n")) {
                    errors.push(format!("sysinfo.txt: {}", e));
                } else {
                    collected += 1;
                }
            }
            {
                let mut sys = System::new_all();
                sys.refresh_all();
                let mut procs = Vec::new();
                for (pid, process) in sys.processes() {
                    let name = process.name().to_string_lossy().to_string();
                    let exe = process.exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "N/A".to_string());
                    let parent = process.parent().map(|p| p.to_string()).unwrap_or_else(|| "0".to_string());
                    let rss = process.memory();
                    procs.push(format!("[{}] {} | parent={} | {}KB | {}", pid, name, parent, rss, exe));
                }
                let path = format!("{}/proclist.txt", output_dir);
                let _ = fs::write(&path, procs.join("\n"));
                collected += 1;
            }
            {
                let networks = Networks::new_with_refreshed_list();
                let mut stats = Vec::new();
                for (name, data) in &networks {
                    stats.push(format!("{}: RX={}B TX={}B pkts_in={} pkts_out={}",
                        name, data.total_received(), data.total_transmitted(),
                        data.total_packets_received(), data.total_packets_transmitted()));
                }
                let path = format!("{}/netstats.txt", output_dir);
                let _ = fs::write(&path, stats.join("\n"));
                collected += 1;
            }
            #[cfg(all(feature = "win-forensics", target_os = "windows"))]
            if cfg!(target_os = "windows") {
                let users = get_os_users();
                let _ = fs::write(format!("{}/users.txt", output_dir), &users);
                collected += 1;
                let groups = get_os_groups();
                let _ = fs::write(format!("{}/groups.txt", output_dir), &groups);
                collected += 1;
            } else if cfg!(target_os = "linux") {
                if let Ok(p) = fs::read_to_string("/etc/passwd") {
                    let _ = fs::write(format!("{}/users.txt", output_dir), &p);
                    collected += 1;
                }
                if let Ok(g) = fs::read_to_string("/etc/group") {
                    let _ = fs::write(format!("{}/groups.txt", output_dir), &g);
                    collected += 1;
                }
            } else if cfg!(target_os = "macos") {
                if let Ok(p) = fs::read_to_string("/etc/passwd") {
                    let _ = fs::write(format!("{}/users.txt", output_dir), &p);
                    collected += 1;
                }
                if let Ok(g) = fs::read_to_string("/etc/group") {
                    let _ = fs::write(format!("{}/groups.txt", output_dir), &g);
                    collected += 1;
                }
            }
            {
                let env_vars: Vec<String> = env::vars().map(|(k, v)| format!("{}={}", k, v)).collect();
                let _ = fs::write(format!("{}/env.txt", output_dir), env_vars.join("\n"));
                collected += 1;
            }
            if cfg!(target_os = "windows") {
                let mut tasks = Vec::new();
                tasks.push("=== WINDOWS SCHEDULED TASKS ===".to_string());
                let tasks_dir = r"C:\Windows\System32\Tasks";
                if let Ok(entries) = fs::read_dir(tasks_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_file() {
                            if let Ok(content) = fs::read_to_string(&path) {
                                tasks.push(format!("--- {:?} ---\n{}", path, content));
                            }
                        }
                    }
                }
                if tasks.len() == 1 {
                    tasks.push("No scheduled tasks found.".to_string());
                }
                let _ = fs::write(format!("{}/scheduled_tasks.txt", output_dir), tasks.join("\n"));
                collected += 1;
            } else if cfg!(target_os = "linux") {
                let mut tasks = Vec::new();
                tasks.push("=== CRON TABS ===".to_string());
                let cron_dirs = vec!["/etc/crontab", "/etc/cron.d", "/var/spool/cron"];
                for d in cron_dirs {
                    if Path::new(d).exists() {
                        if Path::new(d).is_file() {
                            if let Ok(content) = fs::read_to_string(d) {
                                tasks.push(format!("--- {} ---\n{}", d, content));
                            }
                        } else if let Ok(entries) = fs::read_dir(d) {
                            for entry in entries.flatten() {
                                let path = entry.path();
                                if path.is_file() {
                                    if let Ok(content) = fs::read_to_string(&path) {
                                        tasks.push(format!("--- {:?} ---\n{}", path, content));
                                    }
                                }
                            }
                        }
                    }
                }
                tasks.push("\n=== SYSTEMD TIMERS ===".to_string());
                tasks.push(get_linux_timers());
                let _ = fs::write(format!("{}/scheduled_tasks.txt", output_dir), tasks.join("\n"));
                collected += 1;
            } else if cfg!(target_os = "macos") {
                let mut tasks = Vec::new();
                tasks.push("=== LAUNCHD PLIST ===".to_string());
                tasks.push(get_macos_services());
                tasks.push("\n=== CRON ===".to_string());
                let crontab_paths = vec![
                    "/var/at/tabs/root",
                    "/var/at/tabs/local",
                    "/etc/crontab",
                ];
                for ct_path in &crontab_paths {
                    if let Ok(content) = fs::read_to_string(ct_path) {
                        tasks.push(format!("--- {} ---\n{}", ct_path, content));
                    }
                }
                let _ = fs::write(format!("{}/scheduled_tasks.txt", output_dir), tasks.join("\n"));
                collected += 1;
            }
            let manifest = format!(
                "Collection Summary\n\
                 Hostname: {}\n\
                 Timestamp: {}\n\
                 Files collected: {}\n\
                 Errors: {}\n",
                hostname, timestamp, collected,
                if errors.is_empty() { "none".to_string() } else { errors.join(", ") }
            );
            let _ = fs::write(format!("{}/manifest.txt", output_dir), manifest);
            collected += 1;
            let msg = format!("Collection complete: {} files in {}", collected, output_dir);
            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
            let zip_name = format!("{}.zip", output_dir);
            if let Ok(zip_file) = File::create(&zip_name) {
                let mut zip = ZipWriter::new(zip_file);
                let options = ZipFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .compression_level(Some(6));
                if let Ok(entries) = fs::read_dir(&output_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_file() {
                            if let Ok(content) = fs::read(&path) {
                                let name = path.file_name().unwrap().to_string_lossy().to_string();
                                if zip.start_file(&name, options).is_ok() {
                                    let _ = zip.write_all(&content);
                                }
                            }
                        }
                    }
                }
                let _ = zip.finish();
                if let Ok(file_data) = fs::read(&zip_name) {
                    use base64::Engine;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&file_data);
                    let file_msg = format!("FILE_BACK:{}:{}", zip_name, b64);
                    let _ = secure_write(ctx.tcpstream_write, file_msg.as_bytes(), ctx.encryption_key);
                }
                let _ = fs::remove_file(&zip_name);
            }
            true
        }

        _ => false,
    }
}

fn get_sys_info() -> Vec<String> {
    let mut sys = System::new_all();
    let mut output = Vec::new();
    sys.refresh_all();
    output.push("=> system:".to_string());
    output.push(format!("total memory: {} bytes", sys.total_memory()));
    output.push(format!("used memory : {} bytes", sys.used_memory()));
    output.push(format!("total swap  : {} bytes", sys.total_swap()));
    output.push(format!("used swap   : {} bytes", sys.used_swap()));
    output.push(format!("System name:             {:?}", System::name()));
    output.push(format!("System kernel version:   {:?}", System::kernel_version()));
    output.push(format!("System OS version:       {:?}", System::os_version()));
    output.push(format!("System host name:        {:?}", System::host_name()));
    output.push(format!("System uptime:           {:?}", System::uptime()));
    output
}

#[cfg(all(feature = "win-forensics", target_os = "windows"))]
fn get_os_users() -> String {
    let mut output = Vec::new();
    output.push("=== USERS ===".to_string());
    output.push(format!("{:<30} {}", "NAME", "COMMENT"));
    output.push("-".repeat(60));
    unsafe {
        let mut entries_read: u32 = 0;
        let mut total_entries: u32 = 0;
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let result = windows::Win32::NetworkManagement::NetManagement::NetUserEnum(
            None,
            0,
            // windows 0.56 wraps the filter flags in a NET_USER_ENUM_FILTER_FLAGS newtype
            windows::Win32::NetworkManagement::NetManagement::NET_USER_ENUM_FILTER_FLAGS(
                windows::Win32::NetworkManagement::NetManagement::UF_NORMAL_ACCOUNT,
            ),
            &mut buffer,
            65535,
            &mut entries_read,
            &mut total_entries,
            None,
        );
        if result == 0 && !buffer.is_null() {
            let users = std::slice::from_raw_parts(
                buffer as *const windows::Win32::NetworkManagement::NetManagement::USER_INFO_0,
                entries_read as usize,
            );
            for user in users {
                let name = windows::core::PCWSTR::from_raw(user.usri0_name.0)
                    .to_string()
                    .unwrap_or_default();
                output.push(format!("{:<30} {}", name, ""));
            }
            let _ = windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree(Some(buffer as *const _));
        }
    }
    output.join("\n")
}

#[cfg(all(feature = "win-forensics", target_os = "windows"))]
fn get_os_groups() -> String {
    let mut output = Vec::new();
    output.push("=== GROUPS ===".to_string());
    output.push(format!("{:<30} {}", "NAME", "COMMENT"));
    output.push("-".repeat(60));
    unsafe {
        let mut entries_read: u32 = 0;
        let mut total_entries: u32 = 0;
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let result = windows::Win32::NetworkManagement::NetManagement::NetLocalGroupEnum(
            None,
            0,
            &mut buffer,
            65535,
            &mut entries_read,
            &mut total_entries,
            None,
        );
        if result == 0 && !buffer.is_null() {
            let groups = std::slice::from_raw_parts(
                buffer as *const windows::Win32::NetworkManagement::NetManagement::LOCALGROUP_INFO_0,
                entries_read as usize,
            );
            for group in groups {
                let name = windows::core::PCWSTR::from_raw(group.lgrpi0_name.0)
                    .to_string()
                    .unwrap_or_default();
                output.push(format!("{:<30} {}", name, ""));
            }
            let _ = windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree(Some(buffer as *const _));
        }
    }
    output.join("\n")
}

#[cfg(not(all(feature = "win-forensics", target_os = "windows")))]
fn get_os_users() -> String {
    "Windows users not available on this platform".to_string()
}

#[cfg(not(all(feature = "win-forensics", target_os = "windows")))]
fn get_os_groups() -> String {
    "Windows groups not available on this platform".to_string()
}

fn get_linux_timers() -> String {
    let search_dirs = vec![
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ];
    let mut output = Vec::new();
    output.push(format!("{:<40} {:<15} {}", "UNIT", "ACTIVATES", "DESCRIPTION"));
    output.push("-".repeat(75));
    for dir in &search_dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("timer") {
                    if let Ok(content) = fs::read_to_string(&path) {
                        let mut fields = std::collections::HashMap::new();
                        let mut current_section = String::new();
                        for line in content.lines() {
                            let trimmed = line.trim();
                            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                                current_section = trimmed[1..trimmed.len()-1].to_string();
                            } else if let Some((key, value)) = trimmed.split_once('=') {
                                if current_section == "Unit" || current_section == "Service" || current_section == "Timer" {
                                    fields.insert(key.trim().to_string(), value.trim().to_string());
                                }
                            }
                        }
                        let name = path.file_stem()
                            .and_then(|n| n.to_str())
                            .unwrap_or("unknown")
                            .to_string();
                        let description = fields.get("Description")
                            .cloned()
                            .unwrap_or_else(|| "(no description)".to_string());
                        let activates = fields.get("Unit")
                            .cloned()
                            .unwrap_or_else(|| {
                                format!("{}.service", name)
                            });
                        let timer_name = format!("{}.timer", name);
                        output.push(format!("{:<40} {:<15} {}", timer_name, activates, description));
                    }
                }
            }
        }
    }
    if output.len() == 2 {
        output.push("No systemd timer units found.".to_string());
    }
    output.join("\n")
}

fn get_macos_services() -> String {
    let search_dirs = vec![
        "/Library/LaunchDaemons",
        "/Library/LaunchAgents",
        "/System/Library/LaunchDaemons",
        "/System/Library/LaunchAgents",
    ];
    let home = env::var("HOME").unwrap_or_default();
    let user_agents = format!("{}/Library/LaunchAgents", home);
    let mut all_dirs = search_dirs;
    all_dirs.push(&user_agents);
    let mut output = Vec::new();
    output.push(format!("{:<45} {}", "LABEL", "PROGRAM"));
    output.push("-".repeat(80));
    for dir in &all_dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("plist") {
                    if let Ok(content) = fs::read_to_string(&path) {
                        let label = extract_plist_string(&content, "Label");
                        let program = extract_plist_array_string(&content, "ProgramArguments");
                        if let Some(label) = label {
                            let prog_display = program.unwrap_or_else(|| "(not set)".to_string());
                            output.push(format!("{:<45} {}", label, prog_display));
                        }
                    }
                }
            }
        }
    }
    if output.len() == 2 {
        output.push("No launchd plist files found.".to_string());
    }
    output.join("\n")
}

fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{}</key>", key);
    if let Some(pos) = xml.find(&key_tag) {
        let rest = &xml[pos + key_tag.len()..];
        if let Some(start) = rest.find("<string>") {
            let after_start = &rest[start + 8..];
            if let Some(end) = after_start.find("</string>") {
                return Some(after_start[..end].to_string());
            }
        }
    }
    None
}

fn extract_plist_array_string(xml: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{}</key>", key);
    if let Some(pos) = xml.find(&key_tag) {
        let rest = &xml[pos + key_tag.len()..];
        if let Some(array_start) = rest.find("<array>") {
            let array_rest = &rest[array_start + 7..];
            if let Some(array_end) = array_rest.find("</array>") {
                let array_content = &array_rest[..array_end];
                let mut parts = Vec::new();
                let mut i = 0;
                while i < array_content.len() {
                    if let Some(s) = array_content[i..].find("<string>") {
                        let after = &array_content[i + s + 8..];
                        if let Some(e) = after.find("</string>") {
                            parts.push(after[..e].to_string());
                            i += s + 8 + e + 9;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if !parts.is_empty() {
                    return Some(parts.join(" "));
                }
            }
        }
    }
    None
}