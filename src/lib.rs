use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::{fs, path::PathBuf, time::{Duration, SystemTime}};

/// Resolves a config value:
///   - `$VAR_NAME`       → read from environment
///   - `base64:aGVsbG8=` → decode from base64
///   - anything else     → use as-is
pub fn resolve(value: &str) -> Result<String> {
    if let Some(var) = value.strip_prefix('$') {
        std::env::var(var)
            .with_context(|| format!("Environment variable '{var}' not set (check your .env file)"))
    } else if let Some(encoded) = value.strip_prefix("base64:") {
        let bytes = B64.decode(encoded.trim())
            .with_context(|| format!("Invalid base64 value: '{encoded}'"))?;
        String::from_utf8(bytes)
            .context("base64 value is not valid UTF-8")
    } else {
        Ok(value.to_string())
    }
}

/// Prune old backups for a device.
/// Keeps at most `retain_count` backups AND deletes anything older than `retain_days`.
/// Also removes associated `.sha256` files.
/// Returns the number of backup files deleted.
pub fn prune_backups(
    output_dir: &str,
    device_name: &str,
    retain_count: usize,
    retain_days: u64,
) -> Result<usize> {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(retain_days * 86_400))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    // Collect backup files (not hash files) belonging to this device
    let mut files: Vec<PathBuf> = fs::read_dir(output_dir)
        .with_context(|| format!("Cannot read output dir: {output_dir}"))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name.starts_with(device_name)
                && !name.ends_with(".sha256")
                && (name.ends_with(".xml")
                    || name.ends_with(".xml.enc")
                    || name.ends_with(".conf"))
        })
        .collect();

    // Sort newest first
    files.sort_by_key(|p| {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH)
    });
    files.reverse();

    let mut deleted = 0;
    for (i, file) in files.iter().enumerate() {
        let mtime = fs::metadata(file)
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::now());

        if i >= retain_count || mtime < cutoff {
            let _ = fs::remove_file(file);
            // Remove associated hash file
            let hash_path = PathBuf::from(format!("{}.sha256", file.display()));
            let _ = fs::remove_file(hash_path);
            deleted += 1;
        }
    }

    Ok(deleted)
}
