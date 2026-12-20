use std::process::Command;

use crate::secure_write;
use super::CommandContext;

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "connect_ssh")]
        "connect_ssh" => {
            println!("Establishing SSH connection.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: connect_ssh <host> <user> [key_path]\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let user = ctx.tokens[2];
            let key_flag = if ctx.tokens.len() > 3 {
                format!("-i {}", ctx.tokens[3])
            } else {
                String::new()
            };
            let socket_path = format!("/tmp/burrito_ssh_{}_{}", host, std::process::id());
            let child = Command::new("ssh")
                .args(&[
                    "-M", "-S", &socket_path,
                    "-o", "ServerAliveInterval=60",
                    "-o", "ServerAliveCountMax=3",
                    "-o", "StrictHostKeyChecking=no",
                    &key_flag,
                    &format!("{}@{}", user, host),
                    "-N"
                ])
                .spawn();
            match child {
                Ok(_proc) => {
                    let msg = format!("SSH connected to {} as {} (socket: {})", host, user, socket_path);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    println!("{}", msg);
                }
                Err(e) => {
                    let msg = format!("SSH connection error: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                }
            }
            true
        }

        #[cfg(feature = "remote_ssh")]
        "remote_ssh" => {
            println!("Executing command via SSH.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: remote_ssh <host> <command>\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let command = ctx.tokens[2..].join(" ");
            let socket_path = format!("/tmp/burrito_ssh_{}_{}", host, std::process::id());
            let output = Command::new("ssh")
                .args(&["-S", &socket_path, &host, &command])
                .output();
            match output {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let mut result = String::new();
                    if !stdout.is_empty() {
                        result.push_str(&stdout);
                    }
                    if !stderr.is_empty() {
                        result.push_str("\n[stderr] ");
                        result.push_str(&stderr);
                    }
                    result.push('\0');
                    let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
                }
                Err(e) => {
                    let msg = format!("SSH exec error: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                }
            }
            true
        }

        #[cfg(feature = "disconnect_ssh")]
        "disconnect_ssh" => {
            println!("Disconnecting SSH session.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: disconnect_ssh <host>\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let socket_path = format!("/tmp/burrito_ssh_{}_{}", host, std::process::id());
            let _ = Command::new("ssh")
                .args(&["-S", &socket_path, "-O", "exit", host])
                .output();
            let msg = format!("SSH disconnected from {}", host);
            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
            true
        }

        _ => false,
    }
}