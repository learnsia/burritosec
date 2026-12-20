#[cfg(feature = "connect_smb")]
use smolder_tools::remote_exec::{RemoteExecClient, ExecMode};
#[cfg(feature = "connect_smb")]
use smolder_tools::prelude::NtlmCredentials;

use crate::secure_write;
use super::CommandContext;

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "connect_smb")]
        "connect_smb" => {
            println!("Establishing SMB connection.");
            if ctx.tokens.len() < 4 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: connect_smb <host> <domain\\user> <password>\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let domain_user = ctx.tokens[2];
            let password = ctx.tokens[3];
            let parts: Vec<&str> = domain_user.split('\\').collect();
            let (domain, username) = if parts.len() == 2 {
                (parts[0], parts[1])
            } else {
                ("", domain_user)
            };
            let creds = NtlmCredentials::new(
                format!("{}\\{}", domain, username),
                password.to_string()
            );
            let rt = match tokio::runtime::Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    let msg = format!("Error creating runtime: {}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    return true;
                }
            };
            let client_result = rt.block_on(async {
                RemoteExecClient::builder()
                    .server(host.to_string())
                    .credentials(creds)
                    .mode(ExecMode::SmbExec)
                    .connect()
                    .await
            });
            match client_result {
                Ok(_client) => {
                    let msg = format!("SMB connected to {} as {}\\{}", host, domain, username);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                    println!("{}", msg);
                }
                Err(e) => {
                    let msg = format!("SMB connection error: {:?}", e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                }
            }
            true
        }

        #[cfg(feature = "remote_exec")]
        "remote_exec" => {
            println!("Executing command via SMB.");
            if ctx.tokens.len() < 3 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: remote_exec <host> <command>\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let command = ctx.tokens[2..].join(" ");
            let msg = format!("Remote exec on {}: {} (stub - requires persistent SMB session)", host, command);
            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
            true
        }

        #[cfg(feature = "disconnect_smb")]
        "disconnect_smb" => {
            println!("Disconnecting SMB session.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: disconnect_smb <host>\0", ctx.encryption_key);
                return true;
            }
            let host = ctx.tokens[1];
            let msg = format!("SMB disconnected from {}", host);
            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
            true
        }

        _ => false,
    }
}