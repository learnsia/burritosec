use std::net::TcpStream;

pub mod core;
pub mod forensic;
pub mod netscan;
pub mod smb;
pub mod ssh;
pub mod registry;
pub mod triage;
pub mod mbr;
pub mod memexec;

/// Shared context passed to all command handlers
pub struct CommandContext<'a> {
    pub tokens: &'a Vec<&'a str>,
    pub tcpstream_write: &'a mut TcpStream,
    pub encryption_key: &'a Option<[u8; 32]>,
}

/// Dispatch a command to the appropriate module.
/// Returns true if the command was handled, false if unknown.
pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    if core::dispatch(ctx) { return true; }
    if forensic::dispatch(ctx) { return true; }
    if netscan::dispatch(ctx) { return true; }
    if smb::dispatch(ctx) { return true; }
    if ssh::dispatch(ctx) { return true; }
    if registry::dispatch(ctx) { return true; }
    if triage::dispatch(ctx) { return true; }
    if mbr::dispatch(ctx) { return true; }
    if memexec::dispatch(ctx) { return true; }
    false
}