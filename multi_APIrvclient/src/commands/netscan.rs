use std::net::IpAddr;

use crate::secure_write;
use super::CommandContext;

#[cfg(feature = "netscan")]
use std::net::SocketAddr;
#[cfg(feature = "netscan")]
use std::time::{Duration, Instant};
#[cfg(feature = "netscan")]
use tokio::io::AsyncReadExt;

// Small, bounded TCP probes replace the legacy scanner crate, which brought
// in an unmaintained URL/IDN parser. Service labels below come from the port
// number, NOT a protocol fingerprint or a vulnerability assessment.
#[cfg(feature = "netscan")]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(feature = "netscan")]
const BANNER_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(feature = "netscan")]
const MAX_PORTS: u16 = 1024;
#[cfg(feature = "netscan")]
const CONCURRENCY: usize = 32;

#[cfg(feature = "netscan")]
enum PortState {
    Open { service: &'static str, banner: String },
    Closed,
    Filtered,
}

#[cfg(feature = "netscan")]
fn service_for_port(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 587 => "smtp",
        53 => "dns",
        80 | 8080 => "http",
        110 => "pop3",
        143 => "imap",
        443 | 8443 => "https",
        445 => "smb",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5985 => "winrm-http",
        5986 => "winrm-https",
        _ => "unknown",
    }
}

#[cfg(feature = "netscan")]
async fn probe(ip: IpAddr, port: u16) -> PortState {
    let connection = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(SocketAddr::new(ip, port)),
    ).await;
    let mut stream = match connection {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return PortState::Closed,
        Err(_) => return PortState::Filtered,
    };
    // Read only what the service voluntarily sends. No credentials, exploit
    // payloads or HTTP requests are sent. Limit bytes and wait time.
    let mut buffer = [0u8; 256];
    let banner = match tokio::time::timeout(BANNER_TIMEOUT, stream.read(&mut buffer)).await {
        Ok(Ok(count)) => String::from_utf8_lossy(&buffer[..count])
            .chars().filter(|c| !c.is_control()).collect(),
        _ => String::new(),
    };
    PortState::Open { service: service_for_port(port), banner }
}

#[cfg(feature = "netscan")]
async fn scan_ports(ip: IpAddr, start: u16, end: u16) -> Result<String, String> {
    if start == 0 || start > end {
        return Err("Port range must be ordered and start above zero".to_string());
    }
    if end - start >= MAX_PORTS {
        return Err("Port ranges are limited to 1024 ports per command".to_string());
    }
    let started = Instant::now();
    let mut results = Vec::new();
    // At most 32 probes run at once. All tasks have bounded connect/read
    // timeouts, so a silent host does not leave orphaned background probes.
    for first in (start..=end).step_by(CONCURRENCY) {
        let last = first.saturating_add((CONCURRENCY as u16) - 1).min(end);
        let mut handles = Vec::new();
        for port in first..=last {
            handles.push((port, tokio::spawn(probe(ip, port))));
        }
        for (port, handle) in handles {
            let state = handle.await.map_err(|error| format!("Probe failed: {error}"))?;
            results.push((port, state));
        }
    }
    let open = results.iter().filter(|(_, state)| matches!(state, PortState::Open { .. })).count();
    let closed = results.iter().filter(|(_, state)| matches!(state, PortState::Closed)).count();
    let filtered = results.len() - open - closed;
    let mut output = vec![
        format!("=== Network Scan Results for {ip} ==="),
        format!("Duration: {:.2}s", started.elapsed().as_secs_f64()),
        format!("Open ports: {open}"),
        format!("Closed: {closed} | Filtered: {filtered}"),
        String::new(),
    ];
    for (port, state) in results {
        if let PortState::Open { service, banner } = state {
            output.push(format!("OPEN {port:5} | expected_service={service} | banner={banner}"));
        }
    }
    Ok(output.join("\n"))
}

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "netscan")]
        "netscan" => {
            println!("Running bounded async network scan.");
            if ctx.tokens.len() < 4 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: netscan <target> <start_port> <end_port>\0", ctx.encryption_key);
                return true;
            }
            let start_port = ctx.tokens[2].parse::<u16>();
            let end_port = ctx.tokens[3].parse::<u16>();
            let ip = ctx.tokens[1].parse::<IpAddr>();
            let result = match (ip, start_port, end_port) {
                (Ok(ip), Ok(start), Ok(end)) => {
                    match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                        Ok(runtime) => runtime.block_on(scan_ports(ip, start, end)),
                        Err(error) => Err(format!("Cannot create Tokio runtime: {error}")),
                    }
                }
                (Err(_), _, _) => Err("Invalid target IP address".to_string()),
                (_, Err(_), _) => Err("Invalid start port".to_string()),
                (_, _, Err(_)) => Err("Invalid end port".to_string()),
            };
            let result = result.unwrap_or_else(|error| format!("Error: {error}"));
            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
            true
        }
        _ => false,
    }
}

#[cfg(all(test, feature = "netscan"))]
mod tests {
    use super::*;

    #[test]
    fn range_validation_rejects_empty_and_oversized_scans() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        for (start, end) in [(0, 1), (100, 90), (1, 1025)] {
            let error = runtime.block_on(scan_ports("127.0.0.1".parse().unwrap(), start, end)).unwrap_err();
            assert!(error.contains("Port range") || error.contains("1024"));
        }
    }

    #[tokio::test]
    async fn finds_a_local_listener_and_bounds_banner_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, &vec![b'x'; 512]).await;
        });
        let output = scan_ports("127.0.0.1".parse().unwrap(), port, port).await.unwrap();
        server.await.unwrap();
        assert!(output.contains("Open ports: 1"));
        let banner = output.lines().find(|line| line.starts_with("OPEN")).unwrap().split("banner=").nth(1).unwrap();
        assert_eq!(banner.len(), 256);
    }
}
