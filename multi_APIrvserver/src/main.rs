/*
 * burritoSec - Adversary Simulation & Automation Orchestration Server
 *
 * This program is designed for adversary simulation and automation
 * orchestration. It is an alternative to SaltStack, used to stage
 * files and execute commands across distributed systems for security
 * training and adversary simulation exercises.
 *
 * This file implements the server component that:
 *   1. Accepts connections from client agents over TCP
 *   2. Provides a web dashboard for human operators via HTTP
 *   3. Exposes a JSON API for programmatic control
 *   4. Streams real-time events via WebSocket
 *
 * How the server works:
 *   - A TCP listener waits for agents to connect on --port (default 61179)
 *   - An HTTP server serves the dashboard on --webport (default 61180)
 *   - When an agent connects, the server reads its name and adds it to a list
 *   - The operator uses the web dashboard to send commands to agents
 *   - Agents execute commands and send results back over the same TCP connection
 *   - The server forwards results to the operator's browser via WebSocket
 */

use clap::{Arg, Command};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tungstenite::accept;
use tungstenite::Message;

// Crypto for PSK auth and optional message encryption
use crypto_utils::{self, generate_challenge, verify_hmac, encrypt as crypto_encrypt, decrypt as crypto_decrypt, derive_key};

// ============================================================
// Embedded Static Files
// ============================================================

/*
 * We embed the static web files directly into the binary using
 * include_str!. This is the simplest and most reliable way to
 * bundle files with a Rust program.
 *
 * Each file becomes a string constant at compile time. The
 * compiler reads the file and pastes its contents into the
 * binary. This means we don't need to ship separate HTML/CSS/JS
 * files alongside the server executable.
 */
const INDEX_HTML: &str = include_str!("../static/index.html");
const STYLE_CSS: &str = include_str!("../static/style.css");
const APP_JS: &str = include_str!("../static/app.js");
const BUILD_HTML: &str = include_str!("../static/build.html");
const BUILD_JS: &str = include_str!("../static/build.js");

// ============================================================
// Data Structures
// ============================================================

/*
 * ClientInfo stores everything we know about a connected agent.
 *
 * Each agent that connects to the server gets one of these structs.
 * The `stream` field is wrapped in Arc<Mutex<>> so multiple threads
 * can safely write to the same TCP connection.
 *
 * - Arc (Atomic Reference Counted) lets multiple threads share ownership
 * - Mutex (Mutual Exclusion) ensures only one thread writes at a time
 */
struct ClientInfo {
    id: usize,
    agent_name: String,
    address: SocketAddr,
    stream: std::sync::Arc<Mutex<TcpStream>>,
    encryption_key: Option<[u8; 32]>,
}

/*
 * PendingRequest represents a command that was sent to an agent
 * and we're waiting for the response.
 *
 * When the web dashboard sends a command (like "whoami"), it needs
 * to wait for the agent to execute it and send back the result.
 * We use a "channel" — think of it like a buzzer at a restaurant.
 * You place your order, get a buzzer, and wait until it vibrates
 * with your food.
 *
 * The `sender` half of the channel sends the result when it arrives.
 * The `receiver` half (held by the API endpoint) waits for it.
 */
struct PendingRequest {
    sender: mpsc::Sender<String>,
    // The request id chosen by the caller (the web dashboard sends one).
    // It is echoed back in the WebSocket "command_result" event so the
    // browser that sent the command can skip its own live echo - without it
    // the dashboard shows every result twice (once from the HTTP response,
    // once from the WebSocket).
    request_id: Option<String>,
}

/*
 * ClientInfoJson is the data we send to the web browser as JSON.
 *
 * We can't send the raw ClientInfo because it contains a TcpStream,
 * which can't be converted to JSON. So we create a simpler version
 * with just the fields the browser needs.
 */
#[derive(Serialize)]
struct ClientInfoJson {
    id: usize,
    agent_name: String,
    address: String,
}

/*
 * ApiResponse is the standard format for all JSON responses.
 *
 * Every API endpoint returns data in this format so the browser
 * always knows what to expect.
 */
#[derive(Serialize)]
struct ApiResponse {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clients: Option<Vec<ClientInfoJson>>,
}

// ============================================================
// Build Job State
// ============================================================

/*
 * BuildJob tracks the state of a client build request.
 *
 * When a customer requests a custom client build via the web UI,
 * we spawn a cargo build process and track its progress here.
 */
struct BuildJob {
    status: String,         // "building", "success", "error"
    output: String,         // combined stdout + stderr
    binary_path: Option<String>,  // path to the compiled binary
    binary_name: Option<String>,  // filename for download
}

// ============================================================
// Helper Functions
// ============================================================

/*
 * Displays the command prompt on the terminal.
 * This is only used in CLI mode when the operator types commands
 * directly into the server's terminal.
 */
fn get_prompt() {
    print!("> ");
    std::io::stdout().flush().unwrap();
}

/*
 * Removes an agent from the connected clients list.
 *
 * When an agent disconnects (closes its TCP connection), we need
 * to remove it from our list so we don't try to send commands to
 * a connection that no longer exists.
 */
fn remove_client(clients: &Arc<Mutex<Vec<ClientInfo>>>, client_id: usize) {
    let mut lock = clients.lock().unwrap();
    if let Some(pos) = lock.iter().position(|c| c.id == client_id) {
        lock.remove(pos);
    }
}

/*
 * Sends a command to a connected agent over TCP.
 *
 * This function:
 *   1. Locks the client list to safely access it
 *   2. Finds the client by ID
 *   3. Locks the client's TCP stream (only one thread writes at a time)
 *   4. Sends the command with a null terminator (\0)
 *
 * The null terminator is like a period at the end of a sentence —
 * it tells the agent "this is the complete command."
 */
fn send_command_to_client(
    clients: &Arc<Mutex<Vec<ClientInfo>>>,
    client_id: usize,
    command: &str,
) -> Result<(), String> {
    let mut lock = clients
        .lock()
        .map_err(|_| "Failed to lock clients mutex".to_string())?;

    if let Some(client) = lock.iter_mut().find(|c| c.id == client_id) {
        let mut cmd_to_send = command.to_string();

        // Encrypt if the client has an encryption key
        if let Some(ref key) = client.encryption_key {
            cmd_to_send = crypto_encrypt(key, cmd_to_send.as_bytes())
                .map_err(|e| format!("Encryption failed: {}", e))?;
        }

        cmd_to_send.push('\0');

        let mut stream = client
            .stream
            .lock()
            .map_err(|_| "Failed to lock client stream".to_string())?;

        stream
            .write_all(cmd_to_send.as_bytes())
            .map_err(|e| format!("Failed to send command to client {}: {}", client_id, e))?;

        Ok(())
    } else {
        Err(format!("No client with ID {} found.", client_id))
    }
}

/*
 * Sends a command to an agent and waits for the response.
 *
 * This is the synchronous version used by the web API. It:
 *   1. Creates a channel (think: restaurant buzzer)
 *   2. Registers a "pending request" so we know to expect a response
 *   3. Sends the command to the agent
 *   4. Waits up to 30 seconds for the agent to respond
 *   5. Returns the response, or an error if it timed out
 *
 * The pending request is stored in a shared HashMap so the per-client
 * reader thread can find it when the response arrives.
 */
fn execute_command_sync(
    clients: &Arc<Mutex<Vec<ClientInfo>>>,
    pending: &Arc<Mutex<HashMap<(usize, String), PendingRequest>>>,
    client_id: usize,
    command: &str,
    request_id: Option<String>,
) -> Result<String, String> {
    // Create a channel. The sender half will be stored in pending[],
    // and the receiver half will be used to wait for the response.
    let (tx, rx) = mpsc::channel::<String>();

    // Figure out the command prefix (first word) for matching responses.
    // For example, "whoami" becomes "whoami", "dir /tmp" becomes "dir".
    let prefix = command
        .split_whitespace()
        .next()
        .unwrap_or("unknown")
        .to_string();

    // Store the sender in the pending requests map.
    {
        let mut pending_lock = pending.lock().unwrap();
        pending_lock.insert(
            (client_id, prefix.clone()),
            PendingRequest {
                sender: tx,
                request_id,
            },
        );
    }

    // Send the command to the agent.
    send_command_to_client(clients, client_id, command)?;

    // Wait for the response with a 30-second timeout.
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(result) => {
            // Clean up: remove the pending request.
            let mut pending_lock = pending.lock().unwrap();
            pending_lock.remove(&(client_id, prefix));
            Ok(result)
        }
        Err(_) => {
            // Clean up on timeout too.
            let mut pending_lock = pending.lock().unwrap();
            pending_lock.remove(&(client_id, prefix));
            Err("Command timed out after 30 seconds".to_string())
        }
    }
}

/*
 * Returns the operating system name as a string.
 *
 * This is appended to agent names during the handshake so the
 * operator can see what OS each agent is running.
 */
fn get_os_version() -> String {
    let os = std::env::consts::OS;
    format!("{}", os)
}

/*
 * Returns the hostname of the machine the server is running on.
 */
fn get_hostname() -> String {
    let hostname = hostname::get()
        .unwrap()
        .to_string_lossy()
        .to_string();

    if hostname.is_empty() {
        "No_Hostname".to_string()
    } else {
        hostname
    }
}

// ============================================================
// API Key Handling
// ============================================================

/*
 * Hashes an API key using SHA-256.
 *
 * We never store the actual API key — only its hash. This way,
 * even if someone reads the server's memory, they can't figure
 * out the original key. The browser sends the plain key, we
 * hash it and compare.
 *
 * SHA-256 produces a 64-character hex string like:
 * "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
 */
fn hash_api_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

/*
 * Checks if a request has a valid API key.
 *
 * Looks for the "X-API-Key" header in the HTTP request headers.
 * If found, hashes it and compares against the stored hash.
 * Returns true if the key is valid.
 */
fn check_api_key(headers: &[String], stored_hash: &str) -> bool {
    for header in headers {
        if header.to_lowercase().starts_with("x-api-key:") {
            let key = header.splitn(2, ':').nth(1).unwrap_or("").trim();
            let provided_hash = hash_api_key(key);
            return provided_hash == stored_hash;
        }
    }
    false
}

// ============================================================
// HTTP Request Parsing
// ============================================================

/*
 * ParsedHttpRequest holds the parsed components of an HTTP request.
 *
 * When the browser sends a request, it looks like this:
 *
 *   GET /api/clients HTTP/1.1
 *   Host: localhost:61180
 *   X-API-Key: <your-runtime-key>
 *
 * We parse this into structured fields so we can easily access
 * the method, path, headers, and body.
 */
struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<String>,
    body: String,
}

/*
 * Parses a raw HTTP request string into its components.
 *
 * HTTP requests have three parts:
 *   1. The request line: "GET /path HTTP/1.1"
 *   2. The headers: "Host: example.com" (one per line)
 *   3. A blank line separating headers from body
 *   4. The body (only for POST/PUT requests)
 */
fn parse_http_request(request: &str) -> ParsedHttpRequest {
    let mut lines = request.lines();
    let request_line = lines.next().unwrap_or("");

    // Parse the request line: "METHOD /path HTTP/version"
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    let method = parts.get(0).unwrap_or(&"").to_string();
    let path = parts.get(1).unwrap_or(&"/").to_string();

    // Read headers until we hit a blank line
    let mut headers = Vec::new();
    let mut body = String::new();
    let mut past_headers = false;

    for line in lines {
        if past_headers {
            body.push_str(line);
            body.push('\n');
        } else if line.is_empty() {
            past_headers = true;
        } else {
            headers.push(line.to_string());
        }
    }

    ParsedHttpRequest {
        method,
        path,
        headers,
        body: body.trim().to_string(),
    }
}

/*
 * Reads one complete HTTP request from the stream.
 *
 * Reads the header block first, then exactly Content-Length body bytes,
 * looping until they arrive. The previous code did one read() into a fixed
 * 8 KB buffer, which truncated any larger request - for example an /api/exec
 * call with a base64 memexec payload - and the server answered
 * "Invalid JSON body" because it only saw the first half of the JSON.
 */
fn read_http_request(stream: &mut TcpStream) -> Option<String> {
    // Read the headers byte by byte until the blank line that ends them.
    let mut data: Vec<u8> = Vec::new();
    let mut one_byte = [0u8; 1];
    loop {
        match stream.read_exact(&mut one_byte) {
            Ok(()) => {
                data.push(one_byte[0]);
                if data.ends_with(b"\r\n\r\n") || data.ends_with(b"\n\n") {
                    break;
                }
                if data.len() > 64 * 1024 {
                    // Header block unreasonably large - drop the connection.
                    return None;
                }
            }
            Err(_) => break,
        }
    }
    if data.is_empty() {
        return None;
    }

    // Find the body length in the Content-Length header (if any).
    let head = String::from_utf8_lossy(&data);
    let mut content_length: usize = 0;
    for line in head.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    const MAX_BODY: usize = 32 * 1024 * 1024;
    if content_length > MAX_BODY {
        return None;
    }

    // Read the body. One read() is not guaranteed to return everything even
    // when the bytes are already on the way, so loop until we have all of it
    // (or the peer closes the connection).
    let body_start = data.len();
    let mut chunk = [0u8; 4096];
    while data.len() - body_start < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }

    Some(String::from_utf8_lossy(&data).to_string())
}

/*
 * Extracts a query parameter from a URL path.
 *
 * For example, given "/api/files?id=0&path=/tmp", calling
 * get_query_param(path, "id") returns Some("0").
 */
/*
 * Percent-decodes one query-string value ("%20" -> " ", "+" is NOT a space
 * here - query values use strict percent-encoding like encodeURIComponent).
 * Values with no percent-escapes pass through unchanged, so both raw and
 * encoded callers work.
 */
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(h) = value.get(i + 1..i + 3) {
                if let Ok(byte) = u8::from_str_radix(h, 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn get_query_param(path: &str, param: &str) -> Option<String> {
    if let Some(query_start) = path.find('?') {
        let query = &path[query_start + 1..];
        for pair in query.split('&') {
            let mut kv = pair.splitn(2, '=');
            if let (Some(key), Some(value)) = (kv.next(), kv.next()) {
                if key == param {
                    return Some(percent_decode(value));
                }
            }
        }
    }
    None
}

// ============================================================
// HTTP Response Helpers
// ============================================================

/*
 * Sends an HTTP response with the given status code, content type, and body.
 *
 * HTTP responses look like this:
 *
 *   HTTP/1.1 200 OK\r\n
 *   Content-Type: text/html\r\n
 *   Content-Length: 42\r\n
 *   \r\n
 *   <html>...</html>
 */
fn send_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) {
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Access-Control-Allow-Origin: *\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
}

/*
 * Sends an HTTP response with JSON content type.
 */
fn send_json_response(stream: &mut TcpStream, status: &str, body: &str) {
    send_http_response(stream, status, "application/json", body);
}

// ============================================================
// WebSocket Broadcasting
// ============================================================

/*
 * WsSender wraps a WebSocket connection for sending messages.
 *
 * We store WebSocket connections in a shared list so we can
 * broadcast messages to all connected browsers at once.
 * When an agent connects or disconnects, we tell every browser.
 */
struct WsSender {
    // Outbound messages queue through this channel; the per-connection
    // thread below is the ONLY owner of the tungstenite WebSocket, so a
    // slow (or blocked) browser can never freeze the rest of the server.
    tx: mpsc::Sender<String>,
}

/*
 * Broadcasts a JSON message to all connected WebSocket clients.
 *
 * This is like making an announcement over a loudspeaker —
 * every browser connected to the dashboard hears the message
 * at the same time.
 */
fn broadcast_ws(
    ws_clients: &Arc<Mutex<Vec<WsSender>>>,
    message: &str,
) {
    let clients = ws_clients.lock().unwrap();
    for ws_client in clients.iter() {
        // Non-blocking hand-off: if the receiver is gone the send
        // just fails and we skip that client.
        let _ = ws_client.tx.send(message.to_string());
    }
}

// ============================================================
// API Route Handlers
// ============================================================

/*
 * Handles the GET /api/clients endpoint.
 *
 * Returns a JSON list of all connected agents. The browser
 * uses this to populate the agent table and dropdown.
 */
fn handle_api_clients(clients: &Arc<Mutex<Vec<ClientInfo>>>) -> String {
    let lock = clients.lock().unwrap();
    let client_list: Vec<ClientInfoJson> = lock
        .iter()
        .map(|c| ClientInfoJson {
            id: c.id,
            agent_name: c.agent_name.clone(),
            address: c.address.to_string(),
        })
        .collect();

    let response = ApiResponse {
        success: true,
        result: None,
        error: None,
        clients: Some(client_list),
    };

    serde_json::to_string(&response).unwrap_or_else(|_| {
        r#"{"success":false,"error":"Failed to serialize response"}"#.to_string()
    })
}

/*
 * Handles the POST /api/exec endpoint.
 *
 * Receives a JSON body like {"client_id": 0, "command": "whoami"},
 * sends the command to the specified agent, waits for the result,
 * and returns it as JSON.
 */
fn handle_api_exec(
    body: &str,
    clients: &Arc<Mutex<Vec<ClientInfo>>>,
    pending: &Arc<Mutex<HashMap<(usize, String), PendingRequest>>>,
) -> String {
    // Parse the JSON body
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(body);
    let json = match parsed {
        Ok(v) => v,
        Err(_) => {
            let response = ApiResponse {
                success: false,
                result: None,
                error: Some("Invalid JSON body".to_string()),
                clients: None,
            };
            return serde_json::to_string(&response).unwrap();
        }
    };

    // Extract client_id and command
    let client_id = match json.get("client_id").and_then(|v| v.as_u64()) {
        Some(id) => id as usize,
        None => {
            let response = ApiResponse {
                success: false,
                result: None,
                error: Some("Missing client_id".to_string()),
                clients: None,
            };
            return serde_json::to_string(&response).unwrap();
        }
    };

    let command = match json.get("command").and_then(|v| v.as_str()) {
        Some(cmd) => cmd.to_string(),
        None => {
            let response = ApiResponse {
                success: false,
                result: None,
                error: Some("Missing command".to_string()),
                clients: None,
            };
            return serde_json::to_string(&response).unwrap();
        }
    };

    // An optional request id chosen by the caller (the web dashboard sends
    // one so it can recognize - and skip - its own WebSocket echo).
    let request_id = json
        .get("request_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // Execute the command synchronously and return the result
    match execute_command_sync(clients, pending, client_id, &command, request_id) {
        Ok(result) => {
            let response = ApiResponse {
                success: true,
                result: Some(result),
                error: None,
                clients: None,
            };
            serde_json::to_string(&response).unwrap()
        }
        Err(e) => {
            let response = ApiResponse {
                success: false,
                result: None,
                error: Some(e),
                clients: None,
            };
            serde_json::to_string(&response).unwrap()
        }
    }
}

/*
 * Handles the GET /api/help endpoint.
 *
 * Returns a JSON list of all available commands with descriptions.
 * The browser can use this to show command tooltips or autocomplete.
 */
fn handle_api_help() -> String {
    let commands = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commands": [
            {"name": "exec", "args": "<command>", "description": "Execute a shell command"},
            {"name": "pwd", "args": "", "description": "Print current working directory"},
            {"name": "setcwd", "args": "<path>", "description": "Change working directory"},
            {"name": "cat", "args": "<path>", "description": "Read file contents"},
            {"name": "rm", "args": "<path>", "description": "Remove a file"},
            {"name": "dir", "args": "<path>", "description": "List directory contents"},
            {"name": "mkdir", "args": "<path>", "description": "Create a directory"},
            {"name": "rmdir", "args": "<path>", "description": "Remove a directory"},
            {"name": "movefile", "args": "<source> <dest>", "description": "Move or rename a file"},
            {"name": "movedir", "args": "<source> <dest>", "description": "Move a directory recursively"},
            {"name": "upload", "args": "<remote_path> <file_size> <base64_data>", "description": "Upload a file to the agent"},
            {"name": "download", "args": "<remote_path> <local_path>", "description": "Download a file from the agent"},
            {"name": "sysbasic", "args": "", "description": "Basic system information"},
            {"name": "sysdetails", "args": "", "description": "Detailed system information"},
            {"name": "proc", "args": "", "description": "List running processes"},
            {"name": "kproc", "args": "<pid>", "description": "Kill a process by ID"},
            {"name": "env", "args": "", "description": "Show environment variables"},
            {"name": "forensic_info", "args": "", "description": "Show forensic capabilities info"},
            {"name": "proclist", "args": "", "description": "Process list with full paths, users, memory"},
            {"name": "svcstats", "args": "", "description": "Services with paths, status, PIDs"},
            {"name": "usergroup", "args": "", "description": "Enumerate users and groups"},
            {"name": "netstats", "args": "", "description": "Network interfaces + per-process connections"},
            {"name": "netcheck", "args": "<host> <port>", "description": "Quick port connectivity check"},
            {"name": "portverify", "args": "<host> [ports_csv]", "description": "Pre-simulation port verification"},
            {"name": "netscan", "args": "<target> <start_port> <end_port>", "description": "Async port scan with service detection"},
            {"name": "mbr_analyze", "args": "<device_path>", "description": "MBR forensic analysis"},
            {"name": "reg_read", "args": "<hive_path> <key_path>", "description": "Read offline registry HIVE"},
            {"name": "triage", "args": "[output_path]", "description": "Collect forensic artifacts to ZIP (saved to collected/)"},
            {"name": "bodyfile", "args": "<directory> <output_file>", "description": "Create forensic timeline body file"},
            {"name": "cronlist", "args": "", "description": "Enumerate cron jobs and scheduled tasks"},
            {"name": "collect", "args": "[output_dir]", "description": "Run all collection (saved to collected/)"},
            {"name": "scheduled_tasks", "args": "", "description": "List scheduled tasks (cron/systemd/launchd)"},
            {"name": "reg_live", "args": "<key_path>", "description": "Read live Windows registry (Windows only)"},
            {"name": "reg_analyze", "args": "<hive_path>", "description": "Analyze registry for evidences (Windows only)"},
            {"name": "amcache", "args": "[hive_path]", "description": "Parse Amcache.hve (Windows only)"},
            {"name": "prefetch", "args": "[dir_path]", "description": "Parse Prefetch files (Windows only)"},
            {"name": "connect_smb", "args": "<host> <domain\\user> <pass>", "description": "Persistent SMB connection"},
            {"name": "remote_exec", "args": "<host> <command>", "description": "Execute via SMB"},
            {"name": "disconnect_smb", "args": "<host>", "description": "Close SMB connection"},
            {"name": "connect_ssh", "args": "<host> <user> [key_path]", "description": "Persistent SSH connection"},
            {"name": "remote_ssh", "args": "<host> <command>", "description": "Execute via SSH"},
            {"name": "disconnect_ssh", "args": "<host>", "description": "Close SSH connection"},
            {"name": "memexec", "args": "<base64_data>", "description": "Execute PE from memory (Windows only)"}
        ]
    });
    commands.to_string()
}

#[cfg(test)]
mod version_tests {
    use super::handle_api_help;

    #[test]
    fn help_reports_the_cargo_package_version() {
        let help: serde_json::Value = serde_json::from_str(&handle_api_help()).unwrap();
        assert_eq!(help["version"], env!("CARGO_PKG_VERSION"));
    }
}

/*
 * Handles the POST /api/save-output endpoint.
 *
 * Saves command output to a file with agent name and timestamp.
 * Creates an output directory if it doesn't exist.
 */
fn handle_api_save_output(body: &str) -> String {
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(body);
    let json = match parsed {
        Ok(v) => v,
        Err(_) => {
            return serde_json::json!({"success": false, "error": "Invalid JSON body"}).to_string();
        }
    };

    let filename = match json.get("filename").and_then(|v| v.as_str()) {
        Some(f) => f.to_string(),
        None => {
            return serde_json::json!({"success": false, "error": "Missing filename"}).to_string();
        }
    };

    let content = match json.get("content").and_then(|v| v.as_str()) {
        Some(c) => c.to_string(),
        None => {
            return serde_json::json!({"success": false, "error": "Missing content"}).to_string();
        }
    };

    // Create output directory
    let output_dir = std::path::Path::new("output");
    if !output_dir.exists() {
        if let Err(e) = std::fs::create_dir_all(output_dir) {
            return serde_json::json!({"success": false, "error": format!("Failed to create output dir: {}", e)}).to_string();
        }
    }

    let filepath = output_dir.join(&filename);
    match std::fs::write(&filepath, &content) {
        Ok(_) => {
            let path_str = filepath.to_string_lossy().to_string();
            serde_json::json!({"success": true, "path": path_str}).to_string()
        }
        Err(e) => {
            serde_json::json!({"success": false, "error": format!("Failed to write file: {}", e)}).to_string()
        }
    }
}

/*
 * Handles the GET /api/collected endpoint.
 *
 * Returns a JSON list of files in the collected/ directory.
 * The browser uses this to show a file browser for collected artifacts.
 */
fn handle_api_collected() -> String {
    let dir = std::path::Path::new("collected");
    if !dir.exists() {
        return serde_json::json!({"files": []}).to_string();
    }

    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let name = path.file_name().unwrap().to_string_lossy().to_string();
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let modified = std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                files.push(serde_json::json!({
                    "name": name,
                    "size": size,
                    "modified": modified
                }));
            }
        }
    }
    files.sort_by(|a, b| b["modified"].as_u64().cmp(&a["modified"].as_u64()));
    serde_json::json!({"files": files}).to_string()
}

/*
 * Handles the GET /api/collected/download?file=<name> endpoint.
 *
 * Serves a file from the collected/ directory for browser download.
 * Sets Content-Disposition to attachment so the browser saves the file.
 */
fn handle_api_collected_download(stream: &mut TcpStream, path: &str) {
    let filename = match get_query_param(path, "file") {
        Some(f) => f,
        None => {
            send_http_response(stream, "400 Bad Request", "application/json",
                r#"{"error": "Missing file parameter"}"#);
            return;
        }
    };

    // Prevent path traversal
    if filename.contains("..") || filename.contains('/') || filename.contains('\\') {
        send_http_response(stream, "400 Bad Request", "application/json",
            r#"{"error": "Invalid filename"}"#);
        return;
    }

    let filepath = std::path::Path::new("collected").join(&filename);
    if !filepath.exists() {
        send_http_response(stream, "404 Not Found", "application/json",
            r#"{"error": "File not found"}"#);
        return;
    }

    match std::fs::read(&filepath) {
        Ok(data) => {
            let content_type = if filename.ends_with(".zip") {
                "application/zip"
            } else if filename.ends_with(".txt") {
                "text/plain"
            } else {
                "application/octet-stream"
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{}\"\r\nConnection: close\r\n\r\n",
                content_type, data.len(), filename
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&data);
        }
        Err(e) => {
            send_http_response(stream, "500 Internal Server Error", "application/json",
                &format!(r#"{{"error": "Failed to read file: {}"}}"#, e));
        }
    }
}

// ============================================================
// Client Build API Handlers
// ============================================================

/*
 * find_client_dir locates the multi_APIrvclient source tree that the build
 * feature compiles. It used to be hardcoded to "../multi_APIrvclient", which
 * only works when the server's working directory happens to be exactly
 * multi_APIrvserver/ - launch the server from anywhere else (the repo root, a
 * container's /app, a release folder) and it failed with "Client source
 * directory not found".
 *
 * Now we (1) honour a CLIENT_SRC_DIR override, then (2) walk up from the
 * current directory and from the server binary looking for a multi_APIrvclient
 * folder that has a Cargo.toml. That makes the feature work no matter where
 * the server is started from. A valid client dir must contain Cargo.toml.
 */
fn find_client_dir() -> Option<std::path::PathBuf> {
    // 1. Explicit override always wins.
    if let Ok(dir) = std::env::var("CLIENT_SRC_DIR") {
        let p = std::path::PathBuf::from(dir);
        if p.join("Cargo.toml").is_file() {
            return Some(p);
        }
    }

    // 2. Walk up from `start`, checking for multi_APIrvclient/Cargo.toml at
    //    each level (and the classic ../multi_APIrvclient sibling layout).
    fn scan(start: &std::path::Path) -> Option<std::path::PathBuf> {
        let mut dir = Some(start);
        let mut depth = 0;
        while let Some(d) = dir {
            if depth > 6 {
                break;
            }
            let sibling = d.join("multi_APIrvclient");
            if sibling.join("Cargo.toml").is_file() {
                return Some(sibling);
            }
            dir = d.parent();
            depth += 1;
        }
        None
    }

    if let Ok(cwd) = std::env::current_dir() {
        if let Some(p) = scan(&cwd) {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if let Some(p) = scan(exe_dir) {
                return Some(p);
            }
        }
    }
    None
}

/*
 * cargo_available reports whether a Rust toolchain is on PATH. The build
 * feature runs `cargo build`, so without it there is nothing to build with.
 */
fn cargo_available() -> bool {
    std::process::Command::new("cargo")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/*
 * handle_api_build starts a cargo build with the selected features.
 * Expects JSON: {"features": ["forensic", "ssh", ...], "platform": "linux"}
 */
fn handle_api_build(body: &str, builds: &Arc<Mutex<HashMap<String, BuildJob>>>) -> String {
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(body);
    let json = match parsed {
        Ok(v) => v,
        Err(_) => {
            return serde_json::json!({"success": false, "error": "Invalid JSON body"}).to_string();
        }
    };

    let features: Vec<String> = match json.get("features") {
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()
        }
        _ => Vec::new(),
    };

    let platform = json.get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("linux")
        .to_string();

    // Generate a unique build ID
    let build_id = format!("build_{}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis());

    // Determine the client source directory (robust: see find_client_dir).
    // The build compiles multi_APIrvclient, so we need its source tree and a
    // Rust toolchain - neither is present in the tiny prebuilt runtime images.
    let client_dir = match find_client_dir() {
        Some(d) => d,
        None => {
            return serde_json::json!({
                "success": false,
                "error": "Client source not found. The build feature compiles multi_APIrvclient and needs its source tree plus a Rust toolchain (cargo). Set CLIENT_SRC_DIR to the multi_APIrvclient directory. The prebuilt container/unkernel demo ships only binaries and cannot build - run the server from a source checkout (or a builder image) to use this feature."
            }).to_string();
        }
    };

    if !cargo_available() {
        return serde_json::json!({
            "success": false,
            "error": "Rust toolchain (cargo) not found on PATH. The build feature compiles multi_APIrvclient with cargo. Install Rust (https://rustup.rs) or run the server from a builder image that has it."
        }).to_string();
    }

    // Build the cargo command
    let mut args = vec!["build".to_string(), "--release".to_string(), "--no-default-features".to_string()];
    if !features.is_empty() {
        args.push("--features".to_string());
        args.push(features.join(","));
    }

    let binary_name = {
        let mut parts = vec!["multi_rvclient".to_string(), platform.clone()];
        let mut sorted_features = features.clone();
        sorted_features.sort();
        parts.extend(sorted_features);
        parts.join("_")
    };

    // Create the build job
    let job = BuildJob {
        status: "building".to_string(),
        output: format!("Starting build with features: {}\n", features.join(", ")),
        binary_path: None,
        binary_name: None,
    };

    {
        let mut builds_lock = builds.lock().unwrap();
        builds_lock.insert(build_id.clone(), job);
    }

    // Spawn the build process in a background thread
    let builds_clone = Arc::clone(builds);
    let bid = build_id.clone();
    let bn = binary_name.clone();

    std::thread::spawn(move || {
        let output = std::process::Command::new("cargo")
            .args(&args)
            .current_dir(&client_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        let mut child = match output {
            Ok(c) => c,
            Err(e) => {
                let mut builds_lock = builds_clone.lock().unwrap();
                if let Some(job) = builds_lock.get_mut(&bid) {
                    job.status = "error".to_string();
                    job.output.push_str(&format!("Failed to start cargo: {}\n", e));
                }
                return;
            }
        };

        // Read stdout and stderr in real-time
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();

        let stdout_builds = Arc::clone(&builds_clone);
        let stdout_bid = bid.clone();
        let stdout_thread = std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                if let Ok(line) = line {
                    let mut builds_lock = stdout_builds.lock().unwrap();
                    if let Some(job) = builds_lock.get_mut(&stdout_bid) {
                        job.output.push_str(&line);
                        job.output.push('\n');
                    }
                }
            }
        });

        let stderr_builds = Arc::clone(&builds_clone);
        let stderr_bid = bid.clone();
        let stderr_thread = std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                if let Ok(line) = line {
                    let mut builds_lock = stderr_builds.lock().unwrap();
                    if let Some(job) = builds_lock.get_mut(&stderr_bid) {
                        job.output.push_str(&line);
                        job.output.push('\n');
                    }
                }
            }
        });

        let _ = stdout_thread.join();
        let _ = stderr_thread.join();

        // Wait for process to finish
        let exit_status = child.wait();

        // Find the compiled binary
        let release_dir = client_dir.join("target/release");
        let possible_names = vec![
            "multi_rvclient".to_string(),
            bn.clone(),
        ];

        let mut found_binary = None;
        for name in &possible_names {
            let path = release_dir.join(name);
            if path.exists() {
                found_binary = Some(path);
                break;
            }
        }

        // Rename binary to the descriptive name if needed
        let final_path = if let Some(path) = found_binary {
            let target_path = release_dir.join(&bn);
            if path != target_path {
                let _ = std::fs::rename(&path, &target_path);
            }
            Some(target_path)
        } else {
            None
        };

        let mut builds_lock = builds_clone.lock().unwrap();
        if let Some(job) = builds_lock.get_mut(&bid) {
            match exit_status {
                Ok(status) if status.success() => {
                    job.status = "success".to_string();
                    job.output.push_str(&format!("\nBuild complete. Binary: {}\n", bn));
                    job.binary_path = final_path.map(|p| p.to_string_lossy().to_string());
                    job.binary_name = Some(bn);
                }
                Ok(status) => {
                    job.status = "error".to_string();
                    job.output.push_str(&format!("\nBuild failed with exit code: {}\n", status));
                }
                Err(e) => {
                    job.status = "error".to_string();
                    job.output.push_str(&format!("\nBuild process error: {}\n", e));
                }
            }
        }
    });

    serde_json::json!({"success": true, "build_id": build_id}).to_string()
}

/*
 * handle_api_build_status returns the current status of a build.
 */
fn handle_api_build_status(path: &str, builds: &Arc<Mutex<HashMap<String, BuildJob>>>) -> String {
    let build_id = path.split("id=").nth(1)
        .and_then(|s| s.split('&').next())
        .unwrap_or("");

    let builds_lock = builds.lock().unwrap();
    match builds_lock.get(build_id) {
        Some(job) => {
            serde_json::json!({
                "success": true,
                "status": job.status,
                "output": job.output,
                "binary_name": job.binary_name,
            }).to_string()
        }
        None => {
            serde_json::json!({"success": false, "error": "Build not found"}).to_string()
        }
    }
}

/*
 * handle_api_build_download serves the compiled binary for download.
 */
fn handle_api_build_download(stream: &mut TcpStream, path: &str, builds: &Arc<Mutex<HashMap<String, BuildJob>>>) {
    let build_id = path.split("id=").nth(1)
        .and_then(|s| s.split('&').next())
        .unwrap_or("");

    let builds_lock = builds.lock().unwrap();
    match builds_lock.get(build_id) {
        Some(job) => {
            if let Some(ref binary_path) = job.binary_path {
                let path_obj = std::path::Path::new(binary_path);
                if path_obj.exists() {
                    match std::fs::read(path_obj) {
                        Ok(data) => {
                            let filename = job.binary_name.as_deref().unwrap_or("multi_rvclient");
                            let header = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: application/octet-stream\r\n\
                                 Content-Length: {}\r\n\
                                 Content-Disposition: attachment; filename=\"{}\"\r\n\
                                 Connection: close\r\n\r\n",
                                data.len(), filename
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&data);
                            return;
                        }
                        Err(e) => {
                            send_http_response(stream, "500 Internal Server Error", "application/json",
                                &format!(r#"{{"error": "Failed to read binary: {}"}}"#, e));
                            return;
                        }
                    }
                }
            }
            send_http_response(stream, "404 Not Found", "application/json",
                r#"{"error": "Binary not available yet"}"#);
        }
        None => {
            send_http_response(stream, "404 Not Found", "application/json",
                r#"{"error": "Build not found"}"#);
        }
    }
}

// ============================================================
// Main Function
// ============================================================

fn main() {
    // ========================================================
    // Phase 1: Parse command-line arguments
    // ========================================================

    let matches = Command::new("burritoSec Server")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Duane Dunston <thedunston@gmail.com>")
        .about("Adversary Simulation & Automation Orchestration Server")
        .arg(
            Arg::new("IP")
                .short('i')
                .long("address")
                .value_name("ADDRESS")
                .help("IP address to bind to")
                .required(true),
        )
        .arg(
            Arg::new("port")
                .long("port")
                .value_name("PORT")
                .default_value("61179")
                .help("TCP port for agent connections"),
        )
        .arg(
            Arg::new("mode")
                .short('m')
                .long("mode")
                .value_name("MODE")
                .help("Operating mode: cli or web")
                .required(true),
        )
        .arg(
            Arg::new("session")
                .short('s')
                .long("session")
                .value_name("SESSION")
                .help("Session name (used as log file prefix)")
                .required(true),
        )
        .arg(
            Arg::new("webport")
                .short('w')
                .long("webport")
                .value_name("WEBPORT")
                .default_value("61180")
                .help("HTTP port for the web dashboard"),
        )
        .arg(
            Arg::new("api-key")
                .long("api-key")
                .value_name("API_KEY")
                .help("API key for dashboard authentication (required)")
                .required(true),
        )
        .arg(
            Arg::new("psk")
                .long("psk")
                .value_name("PSK")
                .help("Pre-shared key for agent authentication (HMAC-SHA256 challenge-response)"),
        )
        .arg(
            Arg::new("encrypt")
                .long("encrypt")
                .action(clap::ArgAction::SetTrue)
                .help("Enable AES-256-GCM encryption on all agent TCP messages"),
        )
        .get_matches();

    // Extract the parsed arguments into local variables.
    let sessionlog = matches
        .get_one::<String>("session")
        .expect("session argument is required")
        .clone();

    let ipaddress = matches
        .get_one::<String>("IP")
        .expect("IP address argument is required");

    let themode = matches
        .get_one::<String>("mode")
        .expect("mode argument is required")
        .clone();

    let webport = matches
        .get_one::<String>("webport")
        .expect("webport argument is required")
        .clone();

    let port: u16 = matches
        .get_one::<String>("port")
        .expect("port argument is required")
        .parse()
        .expect("Port must be a valid number between 0 and 65535");

    // Hash the API key for storage. We store the hash, not the
    // actual key, for security. When a request comes in, we hash
    // the provided key and compare it to this hash.
    let api_key_plaintext = matches
        .get_one::<String>("api-key")
        .expect("api-key argument is required");
    let api_key_hash = hash_api_key(api_key_plaintext);

    // PSK for agent authentication (optional)
    let psk: Option<Vec<u8>> = matches.get_one::<String>("psk").map(|k| k.as_bytes().to_vec());

    // Encryption flag
    let encrypt_enabled = matches.get_flag("encrypt");

    // Derive encryption key from PSK if both PSK and encrypt are enabled
    let encryption_key: Option<[u8; 32]> = if encrypt_enabled {
        if let Some(ref psk_bytes) = psk {
            Some(derive_key(psk_bytes, b"burritosec-encryption-v1"))
        } else {
            eprintln!("WARNING: --encrypt requires --psk. Encryption disabled.");
            None
        }
    } else {
        None
    };

    // Parse the IP address string into an actual IP address.
    let ip = match ipaddress.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(e) => panic!("Invalid IP address: {}", e),
    };

    println!("burritoSec Server v{} - Adversary Simulation & Automation Orchestration", env!("CARGO_PKG_VERSION"));
    println!("Session: {}", sessionlog);
    println!("Mode: {}", themode);
    if psk.is_some() {
        println!("PSK auth: ENABLED");
    }
    if encryption_key.is_some() {
        println!("Message encryption: ENABLED (AES-256-GCM)");
    }

    // ========================================================
    // Phase 2: Set up shared state
    // ========================================================

    /*
     * Shared state is data that multiple threads need to access.
     * We wrap it in Arc<Mutex<>>:
     *   - Arc lets multiple threads share ownership
     *   - Mutex ensures only one thread accesses it at a time
     *
     * Think of Arc<Mutex<Vec<ClientInfo>>> as a locked safe that
     * multiple people can open, but only one at a time.
     */
    let clients: Arc<Mutex<Vec<ClientInfo>>> = Arc::new(Mutex::new(Vec::new()));
    let pending_requests: Arc<Mutex<HashMap<(usize, String), PendingRequest>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let ws_clients: Arc<Mutex<Vec<WsSender>>> = Arc::new(Mutex::new(Vec::new()));
    let build_jobs: Arc<Mutex<HashMap<String, BuildJob>>> = Arc::new(Mutex::new(HashMap::new()));

    // Shared line variable for CLI mode (used for IPC between stdin thread
    // and client reader threads).
    let line = Arc::new(Mutex::new(String::new()));

    // ========================================================
    // Phase 3: Start the TCP listener for agents
    // ========================================================

    let bindaddress = SocketAddrV4::new(ip, port);
    let tcplistener = TcpListener::bind(bindaddress)
        .expect("Could not bind TCP listener");
    println!("TCP listener bound to {}", bindaddress);

    // ========================================================
    // Phase 4: Start the HTTP server (web mode only)
    // ========================================================

    if themode == "web" {
        let clients_for_http = Arc::clone(&clients);
        let pending_for_http = Arc::clone(&pending_requests);
        let ws_clients_for_http = Arc::clone(&ws_clients);
        let api_key_hash_for_http = api_key_hash.clone();
        let webport_clone = webport.clone();
        let builds_for_http = Arc::clone(&build_jobs);

        std::thread::spawn(move || {
            // Bind the dashboard to the same address the operator selected.
            // Demo/container commands pass -i 0.0.0.0 explicitly; a local lab
            // passing -i 127.0.0.1 does not accidentally expose its API.
            let webport_number: u16 = webport_clone.parse()
                .expect("Web port must be a valid number");
            let http_listener = TcpListener::bind(SocketAddrV4::new(ip, webport_number))
                .expect("Cannot bind HTTP server");

            println!(
                "Web dashboard at http://{}:{}",
                ip, webport_clone
            );

            for stream_result in http_listener.incoming() {
                match stream_result {
                    Ok(mut stream) => {
                        // Peek at the first bytes WITHOUT consuming them.
                        // tungstenite::accept() needs to read the full HTTP
                        // upgrade request including the first line.
                        let mut peek_buf = [0u8; 1024];
                        let peek_len = stream.peek(&mut peek_buf).unwrap_or(0);

                        let is_websocket_upgrade = if peek_len > 0 {
                            let lower = String::from_utf8_lossy(&peek_buf[..peek_len])
                                .to_lowercase();
                            lower.contains("get /ws") && lower.contains("http/")
                        } else {
                            false
                        };

                        if is_websocket_upgrade {
                            // Parse API key from the peeked data
                            let peeked_str = String::from_utf8_lossy(&peek_buf[..peek_len]).to_string();
                            let path_part = peeked_str
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("/ws")
                                .to_string();

                            let ws_key =
                                get_query_param(&path_part, "key")
                                    .unwrap_or_default();
                            let ws_key_hash = hash_api_key(&ws_key);
                            if ws_key_hash != api_key_hash_for_http {
                                // Consume the first line so we can send a response
                                let mut first_line = Vec::new();
                                let mut one_byte = [0u8; 1];
                                loop {
                                    match stream.read_exact(&mut one_byte) {
                                        Ok(()) => {
                                            first_line.push(one_byte[0]);
                                            if one_byte[0] == b'\n' { break; }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                let body = r#"{"success":false,"error":"invalid API key"}"#;
                                let resp = format!(
                                    "HTTP/1.1 401 Unauthorized\r\n\
                                     Content-Type: application/json\r\n\
                                     Content-Length: {}\r\n\
                                     Connection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                continue;
                            }

                            // Pass the UNTOUCHED stream to accept().
                            // No bytes have been consumed, so the full
                            // upgrade request is available.
                            match accept(stream) {
                                Ok(ws_stream) => {
                                    // One thread owns this WebSocket: it
                                    // both flushes the outbound queue and
                                    // reads (and discards) anything the
                                    // browser sends. Reads time out every
                                    // 200ms so outbound messages are never
                                    // stuck behind a quiet connection.
                                    let (tx, rx) =
                                        mpsc::channel::<String>();
                                    let ws_sender = WsSender { tx: tx };
                                    ws_clients_for_http
                                        .lock()
                                        .unwrap()
                                        .push(ws_sender);

                                    std::thread::spawn(move || {
                                        let mut ws = ws_stream;
                                        let _ = ws.get_mut().set_read_timeout(
                                            Some(Duration::from_millis(200)),
                                        );
                                        loop {
                                            // Send everything queued for
                                            // this client first.
                                            let mut closed = false;
                                            while let Ok(msg) = rx.try_recv()
                                            {
                                                if ws
                                                    .send(Message::Text(msg))
                                                    .is_err()
                                                {
                                                    closed = true;
                                                    break;
                                                }
                                            }
                                            if closed {
                                                break;
                                            }
                                            // Then read (and ignore) browser
                                            // messages. A read timeout just
                                            // loops back to flushing.
                                            match ws.read() {
                                                Ok(_) => {}
                                                Err(
                                                    tungstenite::Error::Io(
                                                        ref e,
                                                    ),
                                                ) if e.kind()
                                                    == std::io::ErrorKind::WouldBlock
                                                    || e.kind()
                                                        == std::io::ErrorKind::TimedOut =>
                                                {
                                                    continue;
                                                }
                                                // Any other I/O error on an
                                                // idle read is recoverable -
                                                // Windows reports socket read
                                                // timeouts with error kinds
                                                // other than WouldBlock /
                                                // TimedOut, and a genuinely
                                                // dead peer will fail on the
                                                // next send() instead. Sleep
                                                // so a dead socket cannot spin
                                                // the loop.
                                                Err(
                                                    tungstenite::Error::Io(
                                                        _,
                                                    ),
                                                ) => {
                                                    std::thread::sleep(
                                                        Duration::from_millis(
                                                            200,
                                                        ),
                                                    );
                                                    continue;
                                                }
                                                Err(_) => break,
                                            }
                                        }
                                    });
                                }
                                Err(e) => {
                                    eprintln!(
                                        "WebSocket handshake failed: {}",
                                        e
                                    );
                                }
                            }
                            continue;
                        }

                        // ---- Regular HTTP Request ----
                        // Read the complete request (headers + body).
                        let request_str = match read_http_request(&mut stream) {
                            Some(r) => r,
                            None => continue,
                        };
                        let parsed = parse_http_request(&request_str);

                        // ---- API Key Validation ----
                        // All /api/* routes require a valid API key
                        if parsed.path.starts_with("/api/") {
                            // Check X-API-Key header
                            if !check_api_key(&parsed.headers, &api_key_hash_for_http) {
                                send_json_response(
                                    &mut stream,
                                    "401 Unauthorized",
                                    r#"{"success":false,"error":"invalid API key"}"#,
                                );
                                continue;
                            }
                        }

                        // ---- Route the Request ----
                        match parsed.path.as_str() {
                            // Serve the dashboard HTML
                            "/" => {
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\n\
                                     Content-Type: text/html; charset=utf-8\r\n\
                                     Content-Length: {}\r\n\
                                     X-Content-Type-Options: nosniff\r\n\
                                     X-Frame-Options: DENY\r\n\
                                     Referrer-Policy: no-referrer\r\n\
                                     Content-Security-Policy: default-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'\r\n\
                                     Access-Control-Allow-Origin: *\r\n\r\n{}",
                                    INDEX_HTML.len(),
                                    INDEX_HTML
                                );
                                let _ = stream.write_all(response.as_bytes());
                            }

                            // Serve the CSS stylesheet
                            "/style.css" => {
                                send_http_response(
                                    &mut stream,
                                    "200 OK",
                                    "text/css; charset=utf-8",
                                    STYLE_CSS,
                                );
                            }

                            // Serve the JavaScript file
                            "/app.js" => {
                                send_http_response(
                                    &mut stream,
                                    "200 OK",
                                    "application/javascript; charset=utf-8",
                                    APP_JS,
                                );
                            }

                            // JSON API: List connected agents
                            "/api/clients" => {
                                let json = handle_api_clients(&clients_for_http);
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // JSON API: Execute a command on an agent
                            "/api/exec" if parsed.method == "POST" => {
                                let json = handle_api_exec(
                                    &parsed.body,
                                    &clients_for_http,
                                    &pending_for_http,
                                );
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // JSON API: Get help text
                            "/api/help" => {
                                let json = handle_api_help();
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // JSON API: Save output to file
                            "/api/save-output" if parsed.method == "POST" => {
                                let json = handle_api_save_output(&parsed.body);
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // JSON API: List collected files
                            "/api/collected" => {
                                let json = handle_api_collected();
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // JSON API: Download a collected file
                            path if path.starts_with("/api/collected/download") => {
                                handle_api_collected_download(&mut stream, path);
                            }

                            // Client Builder: Serve build page
                            "/build" => {
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\n\
                                     Content-Type: text/html; charset=utf-8\r\n\
                                     Content-Length: {}\r\n\
                                     X-Content-Type-Options: nosniff\r\n\
                                     X-Frame-Options: DENY\r\n\
                                     Content-Security-Policy: default-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'\r\n\
                                     Access-Control-Allow-Origin: *\r\n\r\n{}",
                                    BUILD_HTML.len(),
                                    BUILD_HTML
                                );
                                let _ = stream.write_all(response.as_bytes());
                            }

                            // Client Builder: Serve build.js
                            "/build.js" => {
                                send_http_response(
                                    &mut stream,
                                    "200 OK",
                                    "application/javascript; charset=utf-8",
                                    BUILD_JS,
                                );
                            }

                            // Client Builder: Start a build
                            "/api/build" if parsed.method == "POST" => {
                                let json = handle_api_build(&parsed.body, &builds_for_http);
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // Client Builder: Check build status
                            path if path.starts_with("/api/build/status") => {
                                let json = handle_api_build_status(path, &builds_for_http);
                                send_json_response(&mut stream, "200 OK", &json);
                            }

                            // Client Builder: Download compiled binary
                            path if path.starts_with("/api/build/download") => {
                                handle_api_build_download(&mut stream, path, &builds_for_http);
                            }

                            // All other /api/* routes: extract id and command,
                            // execute synchronously, return JSON
                            path if path.starts_with("/api/") => {
                                let id = get_query_param(path, "id")
                                    .and_then(|v| v.parse::<usize>().ok())
                                    .unwrap_or(0);
                                // Build the command from the path and query params.
                                // Strip the query string first: "/api/sysinfo?id=0"
                                // must match on "sysinfo", not "sysinfo?id=0".
                                let cmd_str = path
                                    .trim_start_matches("/api/")
                                    .split('?')
                                    .next()
                                    .unwrap_or("");

                                // Build the command from the path and query params
                                let command = match cmd_str {
                                    "sysinfo" => "sysbasic".to_string(),
                                    "sysdetails" => "sysdetails".to_string(),
                                    "processes" => "proc".to_string(),
                                    "env" => "env".to_string(),
                                    "pwd" => "pwd".to_string(),
                                    "kill" => {
                                        let pid = get_query_param(path, "pid").unwrap_or_default();
                                        format!("kproc {}", pid)
                                    }
                                    "files" => {
                                        let p = get_query_param(path, "path")
                                            .unwrap_or_else(|| "/".to_string());
                                        format!("dir {}", p)
                                    }
                                    "file" => {
                                        let p = get_query_param(path, "path")
                                            .unwrap_or_default();
                                        format!("cat {}", p)
                                    }
                                    "mkdir" => {
                                        let p = get_query_param(path, "path")
                                            .unwrap_or_default();
                                        format!("mkdir {}", p)
                                    }
                                    "rmdir" => {
                                        let p = get_query_param(path, "path")
                                            .unwrap_or_default();
                                        format!("rmdir {}", p)
                                    }
                                    "rm" => {
                                        let p = get_query_param(path, "path")
                                            .unwrap_or_default();
                                        format!("rm {}", p)
                                    }
                                    "setcwd" => {
                                        let p = get_query_param(path, "path")
                                            .unwrap_or_default();
                                        format!("setcwd {}", p)
                                    }
                                    "movefile" => {
                                        let from = get_query_param(path, "from").unwrap_or_default();
                                        let to = get_query_param(path, "to").unwrap_or_default();
                                        format!("movefile {} {}", from, to)
                                    }
                                    "movedir" => {
                                        let from = get_query_param(path, "from").unwrap_or_default();
                                        let to = get_query_param(path, "to").unwrap_or_default();
                                        format!("movedir {} {}", from, to)
                                    }
                                    _ => {
                                        send_json_response(
                                            &mut stream,
                                            "404 Not Found",
                                            r#"{"success":false,"error":"unknown endpoint"}"#,
                                        );
                                        continue;
                                    }
                                };

                                match execute_command_sync(
                                    &clients_for_http,
                                    &pending_for_http,
                                    id,
                                    &command,
                                    None, // plain API callers: no echo to skip
                                ) {
                                    Ok(result) => {
                                        let response = ApiResponse {
                                            success: true,
                                            result: Some(result),
                                            error: None,
                                            clients: None,
                                        };
                                        let json = serde_json::to_string(&response).unwrap();
                                        send_json_response(&mut stream, "200 OK", &json);
                                    }
                                    Err(e) => {
                                        let response = ApiResponse {
                                            success: false,
                                            result: None,
                                            error: Some(e),
                                            clients: None,
                                        };
                                        let json = serde_json::to_string(&response).unwrap();
                                        send_json_response(&mut stream, "200 OK", &json);
                                    }
                                }
                            }

                            // Handle CORS preflight requests
                            _ if parsed.method == "OPTIONS" => {
                                let response = "HTTP/1.1 200 OK\r\n\
                                    Access-Control-Allow-Origin: *\r\n\
                                    Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                                    Access-Control-Allow-Headers: Content-Type, X-API-Key\r\n\
                                    Content-Length: 0\r\n\r\n";
                                let _ = stream.write_all(response.as_bytes());
                            }

                            // 404 for everything else
                            _ => {
                                send_json_response(
                                    &mut stream,
                                    "404 Not Found",
                                    r#"{"success":false,"error":"not found"}"#,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("HTTP accept error: {}", e);
                    }
                }
            }
        });
    }

    // ========================================================
    // Phase 5: CLI input thread (for interactive mode)
    // ========================================================

    let clients_for_commands = Arc::clone(&clients);
    let line_for_commands = Arc::clone(&line);

    std::thread::spawn(move || {
        let stdin = std::io::stdin();

        loop {
            get_prompt();
            let mut input_line = String::new();
            match stdin.read_line(&mut input_line) {
                // read_line returns Ok(0) on end-of-file: stdin is closed (the
                // server runs as a daemon or in a container with no terminal
                // attached). Stop prompting - looping here would spin the CPU
                // and flood the log with prompts forever.
                Ok(0) => {
                    println!("\nstdin closed - CLI input disabled (server keeps running).");
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("Failed to read from stdin: {}.", e);
                    break;
                }
            }

            let trimmed = input_line.trim().to_string();
            {
                let mut l = line_for_commands.lock().unwrap();
                *l = trimmed.clone();
            }

            if trimmed.is_empty() {
                continue;
            }

            // Handle built-in CLI commands
            if trimmed == "help" {
                println!("\nAvailable commands:");
                println!("  clients              - List connected agents");
                println!("  help                 - Show this help message");
                println!("  exit                 - Shut down the server");
                println!("\n  --- File Management ---");
                println!("  <id> exec <cmd>      - Execute a shell command");
                println!("  <id> cat <path>      - Read a file");
                println!("  <id> dir <path>      - List directory");
                println!("  <id> mkdir <path>    - Create directory");
                println!("  <id> rmdir <path>    - Remove directory");
                println!("  <id> rm <path>       - Remove a file");
                println!("  <id> movefile <s> <d>- Move or rename a file");
                println!("  <id> movedir <s> <d> - Move a directory recursively");
                println!("  <id> upload <r> <s> <b64> - Upload a file to the agent");
                println!("  <id> download <r> <l>- Download a file from the agent");
                println!("\n  --- Navigation ---");
                println!("  <id> pwd             - Print working directory");
                println!("  <id> setcwd <path>   - Change working directory");
                println!("\n  --- System Info ---");
                println!("  <id> sysbasic        - Basic system information");
                println!("  <id> sysdetails      - Detailed system information");
                println!("  <id> proc            - List running processes");
                println!("  <id> kproc <pid>     - Kill a process by ID");
                println!("  <id> env             - Show environment variables");
                println!("\n  --- Forensic & Security ---");
                println!("  <id> forensic_info   - Show forensic capabilities");
                println!("  <id> proclist        - Process list with full paths, users, memory");
                println!("  <id> svcstats        - Services with paths, status, PIDs");
                println!("  <id> usergroup       - Enumerate users and groups");
                println!("  <id> netstats        - Network interfaces + per-process connections");
                println!("  <id> netcheck <h> <p>- Quick port connectivity check");
                println!("  <id> portverify <h> [p] - Pre-simulation port verification");
                println!("  <id> netscan <ip> <sp> <ep> - Async port scan");
                println!("  <id> mbr_analyze <d> - MBR forensic analysis");
                println!("  <id> reg_read <hive> <key> - Read offline registry HIVE");
                println!("  <id> triage [path]   - Collect forensic artifacts to ZIP (saved to collected/)");
                println!("  <id> bodyfile <dir> <out> - Create forensic timeline body file");
                println!("  <id> cronlist        - Enumerate cron jobs and scheduled tasks");
                println!("  <id> collect [dir]   - Run all collection (saved to collected/)");
                println!("  <id> scheduled_tasks - List scheduled tasks (cron/systemd/launchd)");
                println!("  <id> reg_live <key>  - Read live Windows registry (Windows only)");
                println!("  <id> reg_analyze <h> - Analyze registry for evidences (Windows only)");
                println!("  <id> amcache [path]  - Parse Amcache.hve (Windows only)");
                println!("  <id> prefetch [dir]  - Parse Prefetch files (Windows only)");
                println!("\n  --- Remote Execution ---");
                println!("  <id> connect_smb <h> <d\\u> <p> - Persistent SMB connection");
                println!("  <id> remote_exec <h> <cmd>     - Execute via SMB");
                println!("  <id> disconnect_smb <h>        - Close SMB connection");
                println!("  <id> connect_ssh <h> <u> [key] - Persistent SSH connection");
                println!("  <id> remote_ssh <h> <cmd>      - Execute via SSH");
                println!("  <id> disconnect_ssh <h>        - Close SSH connection");
                println!("\n  --- Staging ---");
                println!("  <id> memexec <b64>   - Execute PE from memory (Windows only)");
                continue;
            }

            if trimmed == "clients" {
                let lock = clients_for_commands.lock().unwrap();
                if lock.is_empty() {
                    println!("No agents connected.");
                } else {
                    println!("ID | Agent Name | Address");
                    println!("-------------------------");
                    for c in lock.iter() {
                        println!("{} | {} | {}", c.id, c.agent_name, c.address);
                    }
                }
                continue;
            }

            if trimmed == "exit" {
                println!("Shutting down...");
                std::process::exit(0);
            }

            // Handle upload command (needs file reading)
            if trimmed.contains("upload") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() < 4 {
                    println!("Usage: <id> upload <remote_path> <local_path>");
                    continue;
                }

                let id_str = parts[0];
                let rfile = parts[2];
                let lpath = parts[3];

                if !std::path::Path::new(lpath).exists() {
                    println!("File does not exist: {}", lpath);
                    continue;
                }

                let mut file = File::open(lpath).unwrap();
                let mut file_buf = Vec::new();
                file.read_to_end(&mut file_buf).unwrap();

                use base64::Engine;
                let encoded = base64::engine::general_purpose::STANDARD.encode(&file_buf);
                let file_size = file_buf.len();
                let upload_command = format!("upload {} {} {}", rfile, file_size, encoded);

                if let Ok(id) = id_str.parse::<usize>() {
                    match send_command_to_client(&clients_for_commands, id, &upload_command) {
                        Ok(_) => println!("Upload sent to client {}", id),
                        Err(e) => eprintln!("Error: {}", e),
                    }
                }
                continue;
            }

            // Handle download command
            if trimmed.contains("download") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() < 4 {
                    println!("Usage: <id> download <remote_path> <local_path>");
                    continue;
                }
            }

            // Forward all other commands to the agent
            let result = run_client_command(&clients_for_commands, &trimmed);
            println!("{}", result);
        }
    });

    // ========================================================
    // Phase 6: Accept agent connections (runs on main thread)
    // ========================================================

    let mut next_id = 0;

    for stream_result in tcplistener.incoming() {
        match stream_result {
            Ok(client_stream) => {
                let client_address = client_stream.peer_addr().unwrap();
                println!("[+] Agent connected: {:?}", client_address);

                // Clone the stream for reading and writing separately.
                // TCP streams need to be cloned because one thread reads
                // and another thread writes — they can't share the same handle.
                let write_stream = client_stream
                    .try_clone()
                    .expect("Failed to clone stream");
                let write_stream_arc = Arc::new(Mutex::new(write_stream));

                // Assign a unique ID to this agent
                let client_id = next_id;
                next_id += 1;

                // Add the agent to our shared list
                {
                    let mut clients_lock = clients.lock().unwrap();
                    clients_lock.push(ClientInfo {
                        id: client_id,
                        agent_name: String::new(),
                        address: client_address,
                        stream: Arc::clone(&write_stream_arc),
                        encryption_key: encryption_key,
                    });
                }

                // Clone shared state for the per-agent thread
                let clients_for_thread = Arc::clone(&clients);
                let pending_for_thread = Arc::clone(&pending_requests);
                let ws_clients_for_thread = Arc::clone(&ws_clients);
                let _line_for_thread = Arc::clone(&line);
                let themode_cloned = themode.clone();
                let sessionlog_cloned = sessionlog.clone();
                let psk_for_thread = psk.clone();
                let enc_key_for_thread = encryption_key;

                // Spawn a thread to handle this agent
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(&client_stream);
                    let mut agent_buf = Vec::new();

                    // Read the agent's name during the handshake.
                    // The agent sends its name followed by a null byte (\0).
                    if let Err(e) = reader.read_until(b'\0', &mut agent_buf) {
                        eprintln!("Error reading agent name: {}", e);
                        remove_client(&clients_for_thread, client_id);
                        return;
                    }

                    let agent_name = String::from_utf8_lossy(&agent_buf)
                        .trim_end_matches('\0')
                        .trim()
                        .to_string();

                    // PSK Challenge-Response Authentication
                    if let Some(ref psk_bytes) = psk_for_thread {
                        let challenge = generate_challenge();

                        // Send challenge to agent
                        {
                            let clients_lock = clients_for_thread.lock().unwrap();
                            if let Some(client) = clients_lock.iter().find(|c| c.id == client_id) {
                                let mut stream = client.stream.lock().unwrap();
                                if let Err(e) = stream.write_all(format!("{}\0", challenge).as_bytes()) {
                                    eprintln!("[Agent {}] Failed to send challenge: {}", client_id, e);
                                    drop(stream);
                                    remove_client(&clients_for_thread, client_id);
                                    return;
                                }
                            } else {
                                remove_client(&clients_for_thread, client_id);
                                return;
                            }
                        }

                        // Read HMAC response from agent
                        let mut hmac_buf = Vec::new();
                        if let Err(e) = reader.read_until(b'\0', &mut hmac_buf) {
                            eprintln!("[Agent {}] Failed to read HMAC response: {}", client_id, e);
                            remove_client(&clients_for_thread, client_id);
                            return;
                        }

                        let agent_hmac = String::from_utf8_lossy(&hmac_buf)
                            .trim_end_matches('\0')
                            .trim()
                            .to_string();

                        // Verify HMAC
                        match verify_hmac(psk_bytes, challenge.as_bytes(), &agent_hmac) {
                            Ok(true) => {
                                println!("[Agent {}] PSK authentication PASSED", client_id);
                            }
                            Ok(false) => {
                                eprintln!("[Agent {}] PSK authentication FAILED - disconnecting", client_id);
                                // Send rejection message
                                let clients_lock = clients_for_thread.lock().unwrap();
                                if let Some(client) = clients_lock.iter().find(|c| c.id == client_id) {
                                    let mut stream = client.stream.lock().unwrap();
                                    let _ = stream.write_all(b"AUTH_FAILED\0");
                                }
                                drop(clients_lock);
                                remove_client(&clients_for_thread, client_id);
                                return;
                            }
                            Err(e) => {
                                eprintln!("[Agent {}] HMAC error: {} - disconnecting", client_id, e);
                                remove_client(&clients_for_thread, client_id);
                                return;
                            }
                        }
                    }

                    // Enrich the agent name with OS and hostname
                    let os_version = get_os_version();
                    let hostname = get_hostname();
                    let full_agent_name = format!("{}-{}-{}", agent_name, os_version, hostname);

                    // Update the agent's name in the shared list
                    {
                        let mut clients_lock = clients_for_thread.lock().unwrap();
                        if let Some(c) = clients_lock.iter_mut().find(|c| c.id == client_id) {
                            c.agent_name = full_agent_name.clone();
                        }
                    }

                    println!(
                        "Agent {} identified as: {}",
                        client_id, full_agent_name
                    );

                    // Broadcast the new agent connection to all browsers
                    let connect_msg = serde_json::json!({
                        "type": "client_connected",
                        "client": {
                            "id": client_id,
                            "agent_name": full_agent_name,
                            "address": client_address.to_string()
                        }
                    });
                    broadcast_ws(&ws_clients_for_thread, &connect_msg.to_string());

                    // Main loop: read messages from the agent
                    loop {
                        let mut buf: Vec<u8> = Vec::new();
                        let bytes_read = match reader.read_until(b'\0', &mut buf) {
                            Ok(b) => b,
                            Err(e) => {
                                eprintln!("Read error from agent {}: {}", client_id, e);
                                break;
                            }
                        };

                        if bytes_read == 0 {
                            println!("Agent {} disconnected", client_id);
                            break;
                        }

                        let raw_message = String::from_utf8_lossy(&buf)
                            .trim_end_matches('\0')
                            .trim()
                            .to_string();

                        // Decrypt message if encryption is enabled
                        let message = if let Some(ref key) = enc_key_for_thread {
                            match crypto_decrypt(key, &raw_message) {
                                Ok(plaintext) => String::from_utf8_lossy(&plaintext).trim().to_string(),
                                Err(e) => {
                                    eprintln!("[Agent {}] Decryption failed: {}", client_id, e);
                                    continue;
                                }
                            }
                        } else {
                            raw_message
                        };

                        // Check if there's a pending synchronous request for this agent.
                        let mut handled = false;
                        let mut ws_result_msg: Option<String> = None;
                        {
                            let mut pending_lock = pending_for_thread.lock().unwrap();

                            // Look for pending requests that match this agent.
                            // We check all prefixes stored for this agent ID.
                            let keys_to_check: Vec<(usize, String)> = pending_lock
                                .keys()
                                .filter(|(id, _)| *id == client_id)
                                .cloned()
                                .collect();

                            for key in keys_to_check {
                                if let Some(request) = pending_lock.remove(&key) {
                                    let _ = request.sender.send(message.clone());

                                    // Queue the result for every dashboard
                                    // browser over WebSocket. This is the
                                    // documented "command_result" event that
                                    // app.js renders as a live output block.
                                    // key.1 holds the command prefix (for
                                    // example "exec" for "exec whoami").
                                    let ws_msg = serde_json::json!({
                                        "type": "command_result",
                                        "client_id": client_id,
                                        "command": key.1,
                                        "request_id": request.request_id,
                                        "result": message.clone()
                                    });
                                    ws_result_msg = Some(ws_msg.to_string());

                                    handled = true;
                                    break;
                                }
                            }
                        }

                        // Broadcast AFTER the pending lock is released.
                        if let Some(msg) = ws_result_msg {
                            broadcast_ws(&ws_clients_for_thread, &msg);
                        }

                        // If no pending request handled it, check for file transfers
                        if !handled && message.starts_with("FILE_BACK:") {
                            let parts: Vec<&str> = message.splitn(3, ':').collect();
                            if parts.len() == 3 {
                                let filename = parts[1];
                                let b64_data = parts[2];
                                use base64::Engine;
                                if let Ok(data) = base64::engine::general_purpose::STANDARD.decode(b64_data) {
                                    let save_dir = "collected";
                                    let _ = std::fs::create_dir_all(save_dir);
                                    let save_path = format!("{}/{}_agent{}", save_dir, filename, client_id);
                                    if let Err(e) = std::fs::write(&save_path, &data) {
                                        eprintln!("[Agent {}] Failed to save file: {}", client_id, e);
                                    } else {
                                        println!("[Agent {}] File saved: {} ({} bytes)", client_id, save_path, data.len());
                                    }
                                } else {
                                    eprintln!("[Agent {}] Failed to decode file data", client_id);
                                }
                            }
                            handled = true;
                        }

                        // If no pending request handled it, use mode-specific output
                        if !handled {
                            match themode_cloned.as_str() {
                                "cli" => {
                                    println!("[Agent {}]: {}", client_id, message);
                                    get_prompt();
                                }
                                "web" => {
                                    println!("[Agent {}]: {}", client_id, message);

                                    // Append to session log file
                                    if let Ok(mut file) = OpenOptions::new()
                                        .append(true)
                                        .create(true)
                                        .open(format!("{}-filename.txt", sessionlog_cloned))
                                    {
                                        let _ = file.write_all(
                                            format!("[Agent {}]: {}\n", client_id, message).as_bytes(),
                                        );
                                    }
                                }
                                _ => {
                                    eprintln!("Unknown mode: {}", themode_cloned);
                                    break;
                                }
                            }
                        }
                    }

                    // Agent disconnected — clean up
                    remove_client(&clients_for_thread, client_id);

                    // Broadcast the disconnection to all browsers
                    let disconnect_msg = serde_json::json!({
                        "type": "client_disconnected",
                        "client_id": client_id
                    });
                    broadcast_ws(&ws_clients_for_thread, &disconnect_msg.to_string());
                });
            }
            Err(e) => {
                eprintln!("Accept error: {}", e);
            }
        }
    }
}

/*
 * Sends a command to an agent from the CLI input.
 *
 * Parses the input to extract the agent ID and command,
 * then calls send_command_to_client().
 */
fn run_client_command(clients: &Arc<Mutex<Vec<ClientInfo>>>, current_line: &str) -> String {
    let mut parts = current_line.splitn(2, ' ');
    let id_str = parts.next().unwrap_or("");
    let cmd = parts.next().unwrap_or("");

    if let Ok(id) = id_str.parse::<usize>() {
        match send_command_to_client(clients, id, cmd) {
            Ok(_) => format!("Command '{}' sent to agent {}", cmd, id),
            Err(e) => format!("Error: {}", e),
        }
    } else {
        "Unknown command. Type 'help' for available commands.".to_string()
    }
}
