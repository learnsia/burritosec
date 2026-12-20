use std::fs;
use std::path::Path;
use std::env;
use std::collections::HashMap;
use std::time::Duration;
use sysinfo::{Networks, System};

#[cfg(all(unix, feature = "bodyfile"))]
use std::os::unix::fs::PermissionsExt;

#[cfg(any(feature = "svcstats", feature = "triage", feature = "scheduled_tasks", feature = "collect"))]
fn parse_systemd_unit(content: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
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
    fields
}

#[cfg(any(feature = "svcstats", feature = "triage"))]
fn get_linux_services() -> String {
    let search_dirs = vec![
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ];
    let mut output = Vec::new();
    output.push(format!("{:<45} {:<10} {}", "UNIT", "LOAD", "DESCRIPTION"));
    output.push("-".repeat(80));
    for dir in &search_dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("service") {
                    if let Ok(content) = fs::read_to_string(&path) {
                        let fields = parse_systemd_unit(&content);
                        let name = path.file_stem()
                            .and_then(|n| n.to_str())
                            .unwrap_or("unknown")
                            .to_string();
                        let description = fields.get("Description")
                            .cloned()
                            .unwrap_or_else(|| "(no description)".to_string());
                        let unit_name = format!("{}.service", name);
                        let load_state = if Path::new(&format!("/run/systemd/system/{}", unit_name)).exists() {
                            "loaded"
                        } else {
                            "not-found"
                        };
                        output.push(format!("{:<45} {:<10} {}", unit_name, load_state, description));
                    }
                }
            }
        }
    }
    if output.len() == 2 {
        output.push("No systemd service units found.".to_string());
    }
    output.join("\n")
}

#[cfg(any(feature = "scheduled_tasks", feature = "collect"))]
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
                        let fields = parse_systemd_unit(&content);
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

#[cfg(any(feature = "svcstats", feature = "triage", feature = "scheduled_tasks", feature = "collect"))]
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

#[cfg(any(feature = "svcstats", feature = "triage", feature = "scheduled_tasks", feature = "collect"))]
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

#[cfg(any(feature = "svcstats", feature = "triage", feature = "scheduled_tasks", feature = "collect"))]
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

#[cfg(all(feature = "win-forensics", target_os = "windows", any(feature = "svcstats", feature = "triage")))]
fn get_windows_services() -> String {
    let mut output = Vec::new();
    output.push(format!("{:<50} {:<15} {}", "SERVICE NAME", "STATE", "DISPLAY NAME"));
    output.push("-".repeat(90));
    let services_key = r"SYSTEM\CurrentControlSet\Services";
    use std::process::Command;
    let reg_output = Command::new("reg")
        .args(&["query", &format!("HKLM\\{}", services_key), "/s"])
        .output();
    match reg_output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if line.contains("HKLM\\") && line.contains(services_key) {
                    if let Some(name) = line.split('\\').last() {
                        if !name.is_empty() {
                            output.push(format!("{:<50} {:<15} {}", name, "registry", "(from registry)"));
                        }
                    }
                }
            }
        }
        Err(_) => {
            output.push("Failed to query services from registry.".to_string());
        }
    }
    if output.len() == 2 {
        output.push("No services found.".to_string());
    }
    output.join("\n")
}

#[cfg(all(feature = "win-forensics", target_os = "windows", any(feature = "usergroup", feature = "collect")))]
fn get_windows_users() -> String {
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

#[cfg(all(feature = "win-forensics", target_os = "windows", any(feature = "usergroup", feature = "collect")))]
fn get_windows_groups() -> String {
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

#[cfg(all(target_os = "linux", feature = "netstats"))]
fn get_linux_connections() -> String {
    let mut output = Vec::new();
    output.push(format!("{:<5} {:<12} {:<25} {:<25} {:<6} {}", "PROTO", "STATE", "LOCAL", "REMOTE", "PID", "PROCESS"));
    output.push("-".repeat(95));
    let inode_map = build_inode_to_process_map();
    let tcp_files = vec![
        ("/proc/net/tcp", "TCP"),
        ("/proc/net/tcp6", "TCP6"),
        ("/proc/net/udp", "UDP"),
        ("/proc/net/udp6", "UDP6"),
    ];
    let mut total = 0;
    for (path, proto) in &tcp_files {
        let lines = parse_proc_net(path, proto, &inode_map);
        total += lines.len();
        output.extend(lines);
    }
    if total == 0 {
        output.push("No network connections found.".to_string());
    }
    output.join("\n")
}

#[cfg(feature = "netstats")]
fn decode_proc_addr(hex_addr: &str) -> String {
    if let Some((ip_hex, port_hex)) = hex_addr.split_once(':') {
        if ip_hex.len() == 8 && port_hex.len() == 4 {
            let ip_bytes: Vec<u8> = (0..4)
                .map(|i| u8::from_str_radix(&ip_hex[i*2..i*2+2], 16).unwrap_or(0))
                .collect();
            let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
            return format!("{}.{}.{}.{}:{}", ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3], port);
        }
    }
    hex_addr.to_string()
}

#[cfg(feature = "netstats")]
fn decode_tcp_state(st: &str) -> &str {
    match st {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[cfg(feature = "netstats")]
fn build_inode_to_process_map() -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    if let Ok(proc_entries) = fs::read_dir("/proc") {
        for entry in proc_entries.flatten() {
            let path = entry.path();
            if let Some(pid_str) = path.file_name().and_then(|n| n.to_str()) {
                if pid_str.parse::<u32>().is_ok() {
                    let fd_dir = path.join("fd");
                    let comm_path = path.join("comm");
                    let process_name = fs::read_to_string(&comm_path)
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| pid_str.to_string());
                    if let Ok(fds) = fs::read_dir(&fd_dir) {
                        for fd in fds.flatten() {
                            if let Ok(link) = fs::read_link(fd.path()) {
                                if let Some(target) = link.to_str() {
                                    if let Some(inode) = target.strip_prefix("socket:[") {
                                        let inode = inode.trim_end_matches(']');
                                        map.insert(inode.to_string(), (pid_str.to_string(), process_name.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    map
}

#[cfg(feature = "netstats")]
fn parse_proc_net(file_path: &str, proto: &str, inode_map: &HashMap<String, (String, String)>) -> Vec<String> {
    let mut lines = Vec::new();
    if let Ok(content) = fs::read_to_string(file_path) {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 10 {
                let local = decode_proc_addr(parts[1]);
                let remote = decode_proc_addr(parts[2]);
                let state = decode_tcp_state(parts[3]);
                let inode = parts[9];
                let (pid, pname) = inode_map.get(inode)
                    .map(|(p, n)| (p.clone(), n.clone()))
                    .unwrap_or_else(|| ("?".to_string(), "?".to_string()));
                lines.push(format!("{} {:<12} {::<25} {::<25} {:<6} {}",
                    proto, state, local, remote, pid, pname));
            }
        }
    }
    lines
}

#[cfg(feature = "netstats")]
const COMMON_SIM_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (3389, "RDP"),
    (5985, "WinRM-HTTP"),
    (5986, "WinRM-HTTPS"),
    (8080, "HTTP-Alt"),
    (8443, "HTTPS-Alt"),
    (9090, "C2-Common"),
    (4444, "C2-Default"),
    (53, "DNS"),
    (135, "MS-RPC"),
    (139, "NetBIOS"),
    (636, "LDAPS"),
    (389, "LDAP"),
    (25, "SMTP"),
    (587, "SMTP-Sub"),
    (1433, "MSSQL"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (27017, "MongoDB"),
    (8888, "Jupyter"),
    (9092, "Kafka"),
];

use crate::secure_write;
use super::CommandContext;

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "forensic_info")]
        "forensic_info" => {
            println!("Sending forensic capabilities info.");
            let mut info = String::from("Available Commands:\n\n");
            info.push_str("[Core] exec <cmd> - Execute shell command\n");
            info.push_str("[Core] download <file> - Download file from agent\n");
            info.push_str("[Core] upload <remote> <size> <b64> - Upload file to agent\n");
            info.push_str("[Core] sysbasic - Basic system info\n");
            info.push_str("[Core] proclist - Process list with full paths\n");
            info.push_str("[Core] cat <file> - Read file contents\n");
            info.push_str("[Core] dir <path> - List directory\n");
            info.push_str("[Core] features - Show compiled features\n");
            if cfg!(feature = "forensic") {
                info.push_str("\n[Forensic] svcstats - Services with paths, status, PIDs\n");
                info.push_str("[Forensic] usergroup - Enumerate users and groups\n");
                info.push_str("[Forensic] netstats - Network interfaces + per-process connections\n");
                info.push_str("[Forensic] netcheck <host> <port> - Quick port connectivity check\n");
                info.push_str("[Forensic] portverify <host> [ports_csv] - Pre-simulation port verification\n");
                info.push_str("[Forensic] mbr_analyze <device> - MBR forensic analysis\n");
                info.push_str("[Forensic] reg_read <hive> <key> - Read offline registry HIVE\n");
                info.push_str("[Forensic] triage [output_path] - Collect forensic artifacts to ZIP\n");
                info.push_str("[Forensic] collect [output_dir] - Run all collection, save to ZIP\n");
                info.push_str("[Forensic] bodyfile <dir> <output> - Forensic body file for timeline\n");
                info.push_str("[Forensic] cronlist - Enumerate cron jobs and scheduled tasks\n");
                info.push_str("[Forensic] scheduled_tasks - List scheduled tasks\n");
            }
            if cfg!(feature = "netscan") {
                info.push_str("\n[Netscan] netscan <target> <start_port> <end_port> - Async port scan\n");
            }
            if cfg!(feature = "smb") {
                info.push_str("\n[SMB] connect_smb <host> <domain\\user> <pass> - Persistent SMB connection\n");
                info.push_str("[SMB] remote_exec <host> <command> - Execute via SMB\n");
                info.push_str("[SMB] disconnect_smb <host> - Close SMB connection\n");
            }
            if cfg!(feature = "ssh") {
                info.push_str("\n[SSH] connect_ssh <host> <user> [key_path] - Persistent SSH connection\n");
                info.push_str("[SSH] remote_ssh <host> <command> - Execute via SSH\n");
                info.push_str("[SSH] disconnect_ssh <host> - Close SSH connection\n");
            }
            if cfg!(all(feature = "win-forensics", target_os = "windows")) {
                info.push_str("\n[Win] reg_live <key_path> - Read live Windows registry\n");
                info.push_str("[Win] reg_analyze <hive_path> - Analyze registry for evidences\n");
                info.push_str("[Win] amcache [hive_path] - Parse Amcache.hve\n");
                info.push_str("[Win] prefetch [dir_path] - Parse Prefetch files\n");
                info.push_str("[Win] memexec <base64_data> - Execute PE from memory\n");
            }
            let _ = secure_write(ctx.tcpstream_write, info.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "proclist")]
        "proclist" => {
            println!("Sending enhanced process list.");
            let mut output = Vec::new();
            let mut sys = System::new_all();
            sys.refresh_all();
            for (pid, process) in sys.processes() {
                let name = process.name().to_string_lossy().to_string();
                let exe_path = process.exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "N/A".to_string());
                let cmd = process.cmd().iter().map(|s| s.to_string_lossy().to_string()).collect::<Vec<_>>().join(" ");
                let rss = process.memory();
                let virt = process.virtual_memory();
                let parent = process.parent().map(|p| p.to_string()).unwrap_or_else(|| "0".to_string());
                output.push(format!("[{}] {} | {} | parent={} | RSS={}KB virt={}KB | {}",
                    pid, name, exe_path, parent, rss, virt, cmd));
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "svcstats")]
        "svcstats" => {
            println!("Sending service statistics.");
            let services = if cfg!(target_os = "windows") {
                #[cfg(all(feature = "win-forensics", target_os = "windows"))]
                { get_windows_services() }
                #[cfg(not(all(feature = "win-forensics", target_os = "windows")))]
                { "Windows services not available".to_string() }
            } else if cfg!(target_os = "linux") {
                get_linux_services()
            } else if cfg!(target_os = "macos") {
                get_macos_services()
            } else {
                "Unknown OS".to_string()
            };
            let result = format!("=== System Services ===\n{}", services);
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "usergroup")]
        "usergroup" => {
            println!("Enumerating users and groups.");
            let mut output = Vec::new();
            if cfg!(target_os = "windows") {
                #[cfg(all(feature = "win-forensics", target_os = "windows"))]
                {
                    let users_out = get_windows_users();
                    output.push(users_out);
                    let groups_out = get_windows_groups();
                    output.push(groups_out);
                }
            } else if cfg!(target_os = "linux") {
                let passwd = fs::read_to_string("/etc/passwd").unwrap_or_else(|_| "Cannot read /etc/passwd".to_string());
                output.push("=== USERS (/etc/passwd) ===".to_string());
                output.push(passwd);
                let group = fs::read_to_string("/etc/group").unwrap_or_else(|_| "Cannot read /etc/group".to_string());
                output.push("\n=== GROUPS (/etc/group) ===".to_string());
                output.push(group);
            } else if cfg!(target_os = "macos") {
                let passwd = fs::read_to_string("/etc/passwd").unwrap_or_else(|_| "Cannot read /etc/passwd".to_string());
                output.push("=== USERS (/etc/passwd) ===".to_string());
                output.push(passwd);
                let group = fs::read_to_string("/etc/group").unwrap_or_else(|_| "Cannot read /etc/group".to_string());
                output.push("\n=== GROUPS (/etc/group) ===".to_string());
                output.push(group);
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "scheduled_tasks")]
        "scheduled_tasks" => {
            println!("Listing scheduled tasks.");
            let mut output = Vec::new();
            if cfg!(target_os = "windows") {
                output.push("=== WINDOWS SCHEDULED TASKS ===".to_string());
                let tasks_dir = r"C:\Windows\System32\Tasks";
                if let Ok(entries) = fs::read_dir(tasks_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_file() {
                            if let Ok(content) = fs::read_to_string(&path) {
                                output.push(format!("--- {:?} ---\n{}", path, content));
                            }
                        }
                    }
                }
                if output.len() == 1 {
                    output.push("No scheduled tasks found.".to_string());
                }
            } else if cfg!(target_os = "linux") {
                output.push("=== CRON TABS ===".to_string());
                let cron_dirs = vec!["/etc/crontab", "/etc/cron.d", "/var/spool/cron"];
                for d in cron_dirs {
                    if Path::new(d).exists() {
                        if Path::new(d).is_file() {
                            let content = fs::read_to_string(d).unwrap_or_else(|_| "Cannot read".to_string());
                            output.push(format!("--- {} ---\n{}", d, content));
                        } else {
                            let entries = fs::read_dir(d);
                            if let Ok(entries) = entries {
                                for entry in entries.flatten() {
                                    let path = entry.path();
                                    if path.is_file() {
                                        let content = fs::read_to_string(&path).unwrap_or_else(|_| "Cannot read".to_string());
                                        output.push(format!("--- {:?} ---\n{}", path, content));
                                    }
                                }
                            }
                        }
                    }
                }
                output.push("\n=== SYSTEMD TIMERS ===".to_string());
                let timers = get_linux_timers();
                output.push(timers);
            } else if cfg!(target_os = "macos") {
                output.push("=== LAUNCHD PLIST ===".to_string());
                let launch_out = get_macos_services();
                output.push(launch_out);
                output.push("\n=== CRON ===".to_string());
                let crontab_paths = vec![
                    "/var/at/tabs/root",
                    "/var/at/tabs/local",
                ];
                let mut cron_found = false;
                for ct_path in &crontab_paths {
                    if let Ok(content) = fs::read_to_string(ct_path) {
                        output.push(format!("--- {} ---\n{}", ct_path, content));
                        cron_found = true;
                    }
                }
                if let Ok(content) = fs::read_to_string("/etc/crontab") {
                    output.push(format!("--- /etc/crontab ---\n{}", content));
                    cron_found = true;
                }
                if !cron_found {
                    output.push("No crontab files found.".to_string());
                }
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "netstats")]
        "netstats" => {
            println!("Sending network statistics.");
            let mut output = Vec::new();
            let networks = Networks::new_with_refreshed_list();
            output.push("=== INTERFACES ===".to_string());
            for (name, data) in &networks {
                output.push(format!("{}: RX={}B TX={}B pkts_in={} pkts_out={} errs_in={} errs_out={}",
                    name,
                    data.total_received(),
                    data.total_transmitted(),
                    data.total_packets_received(),
                    data.total_packets_transmitted(),
                    data.total_errors_on_received(),
                    data.total_errors_on_transmitted(),
                ));
            }
            output.push("\n=== PER-PROCESS CONNECTIONS ===".to_string());
            // Each OS branch is gated at compile time: the helper functions only
            // exist for their own target, so cfg!() runtime checks cannot see them.
            #[cfg(target_os = "linux")]
            {
                let connections = get_linux_connections();
                output.push(connections);
            }
            #[cfg(all(feature = "win-forensics", target_os = "windows"))]
            {
                let connections = crate::get_windows_connections();
                output.push(connections);
            }
            #[cfg(target_os = "macos")]
            {
                let mut mac_output = Vec::new();
                for (name, data) in &networks {
                    mac_output.push(format!("{}: RX={}B TX={}B", name, data.total_received(), data.total_transmitted()));
                }
                output.push(mac_output.join("\n"));
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "netcheck")]
        "netcheck" => {
            println!("Checking port connectivity.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: netcheck <host> <port>\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let port: u16 = match ctx.tokens[2].parse() {
                Ok(p) => p,
                Err(_) => {
                    let _ = secure_write(ctx.tcpstream_write, b"Error: Invalid port number.\0", ctx.encryption_key);
                    return true;
                }
            };
            let addr = format!("{}:{}", host, port);
            let timeout = Duration::from_secs(3);
            let result = match std::net::TcpStream::connect_timeout(&addr.parse::<std::net::SocketAddr>().unwrap_or_else(|_| {
                format!("{}:{}", host, port).parse().unwrap()
            }), timeout) {
                Ok(_) => format!("OPEN  {}:{} ({})", host, port, addr),
                Err(_) => format!("CLOSED/FILTERED {}:{} ({})", host, port, addr),
            };
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "portverify")]
        "portverify" => {
            println!("Running pre-simulation port verification.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: portverify <host> [port1,port2,...]\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let mut output = Vec::new();
            output.push(format!("=== Port Verification for {} ===", host));
            output.push(format!("Timestamp: {:?}", std::time::SystemTime::now()));
            let ports_to_check: Vec<(u16, &str)> = if ctx.tokens.len() > 2 {
                ctx.tokens[2..].iter().filter_map(|p| {
                    p.parse::<u16>().ok().map(|port| (port, "Custom"))
                }).collect()
            } else {
                COMMON_SIM_PORTS.to_vec()
            };
            let mut open_count = 0;
            let mut closed_count = 0;
            for (port, svc_name) in &ports_to_check {
                let addr = format!("{}:{}", host, port);
                let timeout = Duration::from_secs(2);
                match std::net::TcpStream::connect_timeout(&addr.parse::<std::net::SocketAddr>().unwrap_or_else(|_| {
                    format!("{}:{}", host, port).parse().unwrap()
                }), timeout) {
                    Ok(_) => {
                        open_count += 1;
                        output.push(format!("OPEN    {:5}  {:20} {}", port, svc_name, addr));
                    }
                    Err(_) => {
                        closed_count += 1;
                        output.push(format!("CLOSED  {:5}  {:20} {}", port, svc_name, addr));
                    }
                }
            }
            output.push(format!("\nSummary: {} open, {} closed/filtered out of {} ports",
                open_count, closed_count, ports_to_check.len()));
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "bodyfile")]
        "bodyfile" => {
            println!("Creating body file for forensic timeline.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: bodyfile <directory> <output_file>\0", ctx.encryption_key);
                return true;
            }
            let root_dir = ctx.tokens[1];
            let output_file = ctx.tokens[2];
            let mut errors = Vec::new();
            let mut file_count = 0;
            match fs::read_dir(root_dir) {
                Ok(_) => {
                    let mut all_paths = Vec::new();
                    let mut stack = vec![root_dir.to_string()];
                    while let Some(dir) = stack.pop() {
                        if let Ok(entries) = fs::read_dir(&dir) {
                            for entry in entries.flatten() {
                                let path = entry.path();
                                let path_str = path.to_string_lossy().to_string();
                                if let Ok(metadata) = fs::metadata(&path) {
                                    if metadata.is_dir() {
                                        stack.push(path_str.clone());
                                    }
                                }
                                all_paths.push(path_str);
                            }
                        }
                    }
                    let mut body_content = String::new();
                    for path_str in &all_paths {
                        if let Ok(metadata) = fs::metadata(path_str) {
                            let inode = if let Ok(entry) = fs::metadata(path_str) {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::MetadataExt;
                                    entry.ino()
                                }
                                #[cfg(not(unix))]
                                { 0 }
                            } else { 0 };
                            // Permissions::mode() is a Unix-only extension; on
                            // Windows report 0 like the inode/uid/gid fields above.
                            #[cfg(unix)]
                            let mode = {
                                use std::os::unix::fs::PermissionsExt;
                                metadata.permissions().mode()
                            };
                            #[cfg(not(unix))]
                            let mode = 0;
                            let uid = if let Ok(entry) = fs::metadata(path_str) {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::MetadataExt;
                                    entry.uid()
                                }
                                #[cfg(not(unix))]
                                { 0 }
                            } else { 0 };
                            let gid = if let Ok(entry) = fs::metadata(path_str) {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::MetadataExt;
                                    entry.gid()
                                }
                                #[cfg(not(unix))]
                                { 0 }
                            } else { 0 };
                            let size = metadata.len();
                            let atime = metadata.accessed()
                                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let mtime = metadata.modified()
                                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let ctime = metadata.created()
                                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            body_content.push_str(&format!(
                                "0|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                                path_str, inode, mode, uid, gid, size, atime, mtime, ctime, ctime
                            ));
                            file_count += 1;
                        } else {
                            errors.push(format!("Failed to stat: {}", path_str));
                        }
                    }
                    if let Err(e) = fs::write(output_file, &body_content) {
                        errors.push(format!("Failed to write body file: {}", e));
                    }
                }
                Err(e) => {
                    errors.push(format!("Failed to read directory {}: {}", root_dir, e));
                }
            }
            let mut result = format!("Body file created: {} files written to {}", file_count, output_file);
            if !errors.is_empty() {
                result.push_str(&format!("\nErrors: {}", errors.join("; ")));
            }
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "cronlist")]
        "cronlist" => {
            println!("Enumerating cron jobs and scheduled tasks.");
            let mut output = Vec::new();
            let cron_files = vec![
                "/etc/crontab",
                "/etc/anacrontab",
            ];
            output.push("=== SYSTEM CRON FILES ===".to_string());
            for cf in &cron_files {
                if let Ok(content) = fs::read_to_string(cf) {
                    output.push(format!("--- {} ---\n{}", cf, content));
                }
            }
            output.push("\n=== USER CRONTABS ===".to_string());
            if let Ok(entries) = fs::read_dir("/var/spool/cron/crontabs") {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Ok(content) = fs::read_to_string(&path) {
                            output.push(format!("--- {:?} ---\n{}", path, content));
                        }
                    }
                }
            }
            if let Ok(entries) = fs::read_dir("/var/at/tabs") {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Ok(content) = fs::read_to_string(&path) {
                            output.push(format!("--- {:?} ---\n{}", path, content));
                        }
                    }
                }
            }
            output.push("\n=== /etc/cron.d ===".to_string());
            if let Ok(entries) = fs::read_dir("/etc/cron.d") {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        if let Ok(content) = fs::read_to_string(&path) {
                            output.push(format!("--- {:?} ---\n{}", path, content));
                        }
                    }
                }
            }
            output.push("\n=== SYSTEMD TIMERS ===".to_string());
            let search_dirs = vec![
                "/etc/systemd/system",
                "/usr/lib/systemd/system",
                "/lib/systemd/system",
            ];
            for dir in &search_dirs {
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.extension().and_then(|e| e.to_str()) == Some("timer") {
                            if let Ok(content) = fs::read_to_string(&path) {
                                output.push(format!("--- {:?} ---\n{}", path, content));
                            }
                        }
                    }
                }
            }
            output.push("\n=== AT JOBS ===".to_string());
            if let Ok(entries) = fs::read_dir("/var/spool/at") {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        output.push(format!("{:?}", path));
                    }
                }
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        _ => false,
    }
}