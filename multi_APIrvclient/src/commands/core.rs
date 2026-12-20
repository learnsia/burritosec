use std::io::{self, Read, Write};
use std::process::Command;
use std::borrow::Cow;
use std::fs;
use std::path::Path;
use std::env;
use std::thread;
use std::time::Duration;
use sysinfo::{System, Pid};

use crate::secure_write;
use super::CommandContext;

fn executecommand(cmd: &String) -> String {
    let (the_shell, the_arg);
    if std::env::consts::OS == "windows" {
        the_shell = "cmd";
        the_arg = "/c";
    } else {
        the_shell = "bash";
        the_arg = "-c";
    }
    // Run the shell command. If the shell itself cannot be started
    // (for example the binary is missing), return an error message
    // instead of panicking - a panic would kill the whole agent.
    let res: std::process::Output = match Command::new(the_shell)
        .arg(the_arg)
        .arg(cmd)
        .output()
    {
        Ok(res) => res,
        Err(e) => return format!("Error: could not run command: {}", e),
    };
    let stdout: Cow<str> = String::from_utf8_lossy(&res.stdout);
    let stderr: Cow<str> = String::from_utf8_lossy(&res.stderr);
    if stderr.is_empty() {
        stdout.to_string()
    } else {
        stderr.to_string()
    }
}

fn cat(path: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut s = String::new();
    match f.read_to_string(&mut s) {
        Ok(_) => Ok(s),
        Err(e) => Err(e),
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

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "exec")]
        "exec" => {
            println!("Executing command from server.");
            if ctx.tokens.len() < 2 {
                println!("No command provided after 'exec'.");
                // Always answer the server exactly once, even on error,
                // so it does not wait 30 seconds for a response.
                let _ = secure_write(ctx.tcpstream_write, b"Error: No command provided after 'exec'.\0", ctx.encryption_key);
                return true;
            }
            let command_to_run = ctx.tokens[1..].join(" ");
            let mut output = executecommand(&command_to_run);
            output.push('\0');
            let _ = secure_write(ctx.tcpstream_write, output.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "upload")]
        "upload" => {
            println!("Uploading file from server.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No filename provided for upload.\0", ctx.encryption_key);
                return true;
            }
            // The server sends: upload <remote_file> <file_size> <base64_data>
            // so the base64 payload lives in tokens[3] and must be present.
            if ctx.tokens.len() < 4 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No file data provided for upload.\0", ctx.encryption_key);
                return true;
            }
            let remote_file = ctx.tokens[1];
            use base64::Engine;
            // Decode the base64 payload. Bad input gets one "Error: ..."
            // response instead of panicking the agent.
            let file_contents = match base64::engine::general_purpose::STANDARD.decode(ctx.tokens[3]) {
                Ok(data) => data,
                Err(e) => {
                    let msg = format!("Error: invalid base64 file data: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            // Create the file on disk. A bad path or missing permission
            // also gets one "Error: ..." response instead of a panic.
            let mut file = match std::fs::File::create(&remote_file) {
                Ok(f) => f,
                Err(e) => {
                    let msg = format!("Error: could not create file: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            // Write the bytes; a full disk or revoked permission gets one
            // "Error: ..." response instead of a panic.
            if let Err(e) = file.write_all(&file_contents) {
                let msg = format!("Error: could not write file: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            // Send exactly ONE response below. The old bare "\0" framing
            // message was removed: secure_write() adds the \0 framing
            // itself and extra responses corrupt the next command's result.
            if Path::new(&remote_file).exists() {
                let _ = secure_write(ctx.tcpstream_write, b"File uploaded successfully.\0", ctx.encryption_key);
            } else {
                let _ = secure_write(ctx.tcpstream_write, b"Error: File upload failed.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "download")]
        "download" => {
            println!("Downloading file to server.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No filename provided for download.\0", ctx.encryption_key);
                return true;
            }
            let filename = ctx.tokens[1];
            // Open and read the file. A missing file or read error gets
            // one "Error: ..." response instead of panicking the agent.
            let mut file = match std::fs::File::open(&filename) {
                Ok(f) => f,
                Err(e) => {
                    let msg = format!("Error: could not open file: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            let mut file_buf = Vec::new();
            if let Err(e) = file.read_to_end(&mut file_buf) {
                let msg = format!("Error: could not read file: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            // The file contents are the one and only response. secure_write()
            // adds the \0 framing itself, so no extra terminator message is
            // sent (extra responses corrupt the next command's result).
            let _ = secure_write(ctx.tcpstream_write, &file_buf, ctx.encryption_key);
            let _ = ctx.tcpstream_write.flush();
            true
        }

        #[cfg(feature = "rm")]
        "rm" => {
            println!("Removing file from server.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No filename provided for removal.\0", ctx.encryption_key);
                return true;
            }
            let filename = ctx.tokens[1];
            if !Path::exists(Path::new(filename)) {
                let _ = secure_write(ctx.tcpstream_write, b"File doesn't exist.\0", ctx.encryption_key);
                return true;
            }
            // Delete the file. Permission errors get one "Error: ..."
            // response instead of panicking the agent.
            if let Err(e) = fs::remove_file(filename) {
                let msg = format!("Error: could not delete file: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            if !Path::exists(Path::new(filename)) {
                let _ = secure_write(ctx.tcpstream_write, b"File deleted.\0", ctx.encryption_key);
            } else {
                let _ = secure_write(ctx.tcpstream_write, b"Error: File deletion failed.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "rmdir")]
        "rmdir" => {
            println!("Removing directory from server.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No directory provided for removal.\0", ctx.encryption_key);
                return true;
            }
            let directory = ctx.tokens[1];
            if !Path::exists(Path::new(directory)) {
                let _ = secure_write(ctx.tcpstream_write, b"Directory doesn't exist.\0", ctx.encryption_key);
                return true;
            }
            // Delete the directory. Permission errors get one "Error: ..."
            // response instead of panicking the agent.
            if let Err(e) = fs::remove_dir_all(directory) {
                let msg = format!("Error: could not delete directory: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            // Send exactly ONE response (the check below). The old extra
            // "Directory deleted." message here would corrupt the result
            // of the next command on the server.
            if Path::exists(Path::new(directory)) {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Directory deletion failed.\0", ctx.encryption_key);
            } else {
                let _ = secure_write(ctx.tcpstream_write, b"Directory deleted.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "movefile")]
        "movefile" => {
            println!("Moving file or directory from server.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No source provided for moving.\0", ctx.encryption_key);
                return true;
            }
            let source = ctx.tokens[1];
            let destination = ctx.tokens[2];
            if !Path::exists(Path::new(source)) {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Source file doesn't exist.\0", ctx.encryption_key);
                return true;
            }
            // Rename the file or directory. Cross-device or permission
            // errors get one "Error: ..." response instead of a panic.
            if let Err(e) = fs::rename(source, destination) {
                let msg = format!("Error: could not move file or directory: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            if !Path::exists(Path::new(source)) {
                let _ = secure_write(ctx.tcpstream_write, b"File or directory moved.\0", ctx.encryption_key);
            } else {
                let _ = secure_write(ctx.tcpstream_write, b"Error: File or directory move failed.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "movedir")]
        "movedir" => {
            println!("Moving directory from server.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No source directory provided for moving.\0", ctx.encryption_key);
                return true;
            }
            let source = ctx.tokens[1];
            let destination = ctx.tokens[2];
            if !Path::exists(Path::new(source)) {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Source directory doesn't exist.\0", ctx.encryption_key);
                return true;
            }
            let src = Path::new(source);
            let dst = Path::new(destination);
            // Move the directory tree. Errors get one "Error: ..." response
            // instead of panicking the agent.
            if let Err(e) = crate::move_dir_recursive(src, dst) {
                let msg = format!("Error: could not move directory: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            if Path::exists(Path::new(destination)) {
                let _ = secure_write(ctx.tcpstream_write, b"Directory moved.\0", ctx.encryption_key);
            } else {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Directory move failed.\0", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "dir")]
        "dir" => {
            println!("Listing directory from server.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No directory provided for listing.\0", ctx.encryption_key);
                return true;
            }
            let directory = ctx.tokens[1];
            // Collect the entries first and send ONE message with the names
            // joined by newlines (one filename per line). The server pairs
            // one response per command, so one message per filename would
            // corrupt the results of later commands.
            match fs::read_dir(directory) {
                Ok(entries) => {
                    let mut names = Vec::new();
                    for entry in entries {
                        match entry {
                            Ok(path) => {
                                let filename = path.file_name().to_string_lossy().to_string();
                                names.push(filename);
                            }
                            Err(e) => {
                                eprintln!("Error: {}", e);
                                let msg = format!("Error: {}", e);
                                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                                return true;
                            }
                        }
                    }
                    let result = names.join("\n");
                    let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    let msg = format!("Error: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                }
            }
            true
        }

        #[cfg(feature = "mkdir")]
        "mkdir" => {
            println!("Creating directory on host.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No directory provided for creation.\0", ctx.encryption_key);
                return true;
            }
            let newdirectory = ctx.tokens[1];
            // Create the directory (and its parents). Errors get one
            // "Error: ..." response instead of panicking the agent.
            if let Err(e) = fs::create_dir_all(newdirectory) {
                let msg = format!("Error: could not create directory: {}", e);
                let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                return true;
            }
            if Path::new(newdirectory).exists() {
                println!("Directory created successfully.");
                let _ = secure_write(ctx.tcpstream_write, b"Directory created successfully.", ctx.encryption_key);
            } else {
                println!("Directory creation failed.");
                let _ = secure_write(ctx.tcpstream_write, b"Error: Directory creation failed.", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "cat")]
        "cat" => {
            println!("cat a file and send file contents to the server.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No filename provided for cat.\0", ctx.encryption_key);
                return true;
            }
            let filename = ctx.tokens[1];
            match cat(&Path::new(&filename)) {
                Ok(contents) => {
                    let _ = secure_write(ctx.tcpstream_write, contents.as_bytes(), ctx.encryption_key);
                }
                Err(s) => {
                    eprintln!("Error: {}", s);
                    // Also answer the server with one "Error: ..." response
                    // so it does not wait 30 seconds for a reply.
                    let msg = format!("Error: {}", s);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                }
            }
            true
        }

        #[cfg(feature = "sysbasic")]
        "sysbasic" => {
            println!("Sending basic system information to server.");
            let output = get_sys_info();
            // Join the lines into ONE response. The server pairs one
            // message per command, so a message per line would corrupt
            // the results of later commands.
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "sysdetails")]
        "sysdetails" => {
            println!("Sending detailed system information to server.");
            let mut sys = System::new_all();
            sys.refresh_all();
            let mut output = get_sys_info();
            output.push(format!("NB CPUs: {}", sys.cpus().len()));
            for (pid, process) in sys.processes() {
                output.push(format!("[{pid}] {:?} {:?} {:?} {:?}", process.name(), process.cmd(), process.environ(), process.exe()));
            }
            let disks = sysinfo::Disks::new_with_refreshed_list();
            output.push("=> disks:".to_string());
            for disk in &disks {
                output.push(format!("{disk:?}"));
            }
            let networks = sysinfo::Networks::new_with_refreshed_list();
            output.push("=> networks:".to_string());
            for (interface_name, data) in &networks {
                output.push(format!("{interface_name}: {} B (down) / {} B (up)", data.total_received(), data.total_transmitted()));
            }
            let components = sysinfo::Components::new_with_refreshed_list();
            output.push("=> components:".to_string());
            for component in &components {
                output.push(format!("{component:?}"));
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "env")]
        "env" => {
            println!("Sending environment variables to server.");
            let output = env::vars().collect::<Vec<(String, String)>>();
            // ONE response only: secure_write() adds the \0 framing itself.
            // The old second (empty) message would corrupt the result of
            // the next command on the server.
            let _ = secure_write(ctx.tcpstream_write, format!("{:?}", output).as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "proc")]
        "proc" => {
            println!("Sending list of processes to server.");
            let mut sys = System::new_all();
            sys.refresh_all();
            let mut output = Vec::new();
            for (pid, process) in sys.processes() {
                if process.cmd().is_empty() {
                    continue;
                }
                let p_path = process.cmd().get(0).unwrap();
                let p_path = p_path.to_string_lossy().to_string();
                let p_tmp = p_path.split(' ').collect::<Vec<&str>>();
                let p_tmppath = p_tmp[0];
                output.push(format!("[{pid}] {:?} {}", process.name(), p_tmppath));
            }
            let result = output.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "kproc")]
        "kproc" => {
            println!("Kills a process.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No process ID provided.", ctx.encryption_key);
                return true;
            }
            // Parse the PID once. A non-numeric PID gets one "Error: ..."
            // response instead of a panic.
            let the_pid = match ctx.tokens[1].parse::<usize>() {
                Ok(pid) => pid,
                Err(_) => {
                    let _ = secure_write(ctx.tcpstream_write, b"Error: Invalid process ID.", ctx.encryption_key);
                    return true;
                }
            };
            let mut sys = System::new_all();
            sys.refresh_all();
            if let Some(process) = sys.process(Pid::from(the_pid.clone())) {
                process.kill();
            }
            thread::sleep(Duration::from_secs(5));
            let proc = System::new_all();
            let mut pid_vec = Vec::new();
            for (pid, _process) in proc.processes() {
                pid_vec.push(pid.as_u32() as usize);
            }
            if pid_vec.contains(&the_pid) {
                let _ = secure_write(ctx.tcpstream_write, b"Process was not killed.", ctx.encryption_key);
            } else {
                let _ = secure_write(ctx.tcpstream_write, b"Process killed.", ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "pwd")]
        "pwd" => {
            println!("Sending current directory to server.");
            // current_dir() fails when the working directory was deleted;
            // answer with one "Error: ..." response instead of panicking.
            let current_dir = match env::current_dir() {
                Ok(dir) => dir,
                Err(e) => {
                    let msg = format!("Error: could not get current directory: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            let current_dir = current_dir.to_string_lossy().to_string();
            let _ = secure_write(ctx.tcpstream_write, current_dir.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "setcwd")]
        "setcwd" => {
            println!("Setting current directory.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: No directory provided.", ctx.encryption_key);
                return true;
            }
            let directory = ctx.tokens[1];
            if Path::new(directory).exists() {
                let root = Path::new(directory);
                // set_current_dir can still fail (for example permission
                // denied); send one "Error: ..." response instead of
                // panicking on assert!.
                if let Err(e) = env::set_current_dir(&root) {
                    let msg = format!("Error: could not change directory: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
                let _ = secure_write(ctx.tcpstream_write, b"Successfully changed working directory.", ctx.encryption_key);
            } else {
                let dir_error = format!("Error: Directory {} does not exist.", directory);
                let _ = secure_write(ctx.tcpstream_write, dir_error.as_bytes(), ctx.encryption_key);
            }
            true
        }

        #[cfg(feature = "features")]
        "features" => {
            println!("Reporting compiled features.");
            let mut features = Vec::new();
            features.push("Compiled Features:".to_string());
            features.push(format!("  core:           true"));
            features.push(format!("  forensic:       {}", cfg!(feature = "forensic")));
            features.push(format!("  netscan:        {}", cfg!(feature = "netscan")));
            features.push(format!("  smb:            {}", cfg!(feature = "smb")));
            features.push(format!("  ssh:            {}", cfg!(feature = "ssh")));
            features.push(format!("  win-forensics:  {}", cfg!(feature = "win-forensics")));
            features.push(format!("  OS target:      {}", std::env::consts::OS));
            features.push(format!("  Arch:           {}", std::env::consts::ARCH));
            let result = features.join("\n");
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }

        _ => false,
    }
}