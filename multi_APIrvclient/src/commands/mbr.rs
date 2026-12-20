use std::fs::File;

use crate::secure_write;
use super::CommandContext;

pub fn dispatch(ctx: &mut CommandContext<'_>) -> bool {
    match ctx.tokens[0] {
        #[cfg(feature = "mbr_analyze")]
        "mbr_analyze" => {
            println!("Running MBR forensic analysis.");
            if ctx.tokens.len() < 2 {
                let _ = secure_write(ctx.tcpstream_write, b"Error: Usage: mbr_analyze <device_path>\0", ctx.encryption_key);
                return true;
            }
            let device_path = ctx.tokens[1];
            match File::open(device_path) {
                Ok(mut file) => {
                    let metadata = match file.metadata() {
                        Ok(m) => m,
                        Err(e) => {
                            let msg = format!("Error reading device metadata: {}", e);
                            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                            return true;
                        }
                    };
                    match mbr_forensic::analyse(&mut file, metadata.len()) {
                        Ok(analysis) => {
                            let mut output = Vec::new();
                            output.push(format!("=== MBR Forensic Analysis: {} ===", device_path));
                            output.push(format!("Disk Serial: {:#010X}", analysis.disk_serial));
                            output.push(format!("Boot Code: {:?}", analysis.boot_code_id));
                            output.push(format!("Partitioning Era: {:?}", analysis.era));
                            output.push(format!("Partitions: {}", analysis.partitions.len()));
                            output.push(format!("Gaps: {}", analysis.gaps.len()));
                            output.push(format!("Anomalies: {}", analysis.anomalies.len()));
                            if let Some(max) = analysis.max_severity() {
                                output.push(format!("Max Severity: {:?}", max));
                            }
                            output.push(String::new());
                            output.push("--- Partitions ---".to_string());
                            for (i, part) in analysis.partitions.iter().enumerate() {
                                output.push(format!("  [{}] {:?}", i, part));
                            }
                            if !analysis.gaps.is_empty() {
                                output.push(String::new());
                                output.push("--- Gaps ---".to_string());
                                for gap in &analysis.gaps {
                                    output.push(format!("  {:?}", gap));
                                }
                            }
                            if !analysis.anomalies.is_empty() {
                                output.push(String::new());
                                output.push("--- Anomalies ---".to_string());
                                for anomaly in &analysis.anomalies {
                                    output.push(format!("  [{:?}] offset={:#x} {}", anomaly.severity, anomaly.offset, anomaly.note));
                                }
                            }
                            let result = output.join("\n");
                            let _ = secure_write(ctx.tcpstream_write, result.as_bytes(), ctx.encryption_key);
                        }
                        Err(e) => {
                            let msg = format!("MBR analysis error: {}", e);
                            let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("Error opening device {}: {}", device_path, e);
                    let _ = secure_write(ctx.tcpstream_write, msg.as_bytes(), ctx.encryption_key);
                }
            }
            true
        }

        _ => false,
    }
}