use anyhow::{anyhow, Context, Result};
use chrono::Local;
use pfsense_backup::{prune_backups, resolve};
use regex::Regex;
use reqwest::{cookie::Jar, redirect::Policy, Client};
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

// --- Configuration -------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct Config {
    output_dir: String,
    #[serde(default = "default_retain_count")]
    retain_count: usize,
    #[serde(default = "default_retain_days")]
    retain_days: u64,
    firewalls: Vec<Firewall>,
}

fn default_retain_count() -> usize { 7 }
fn default_retain_days() -> u64 { 30 }

#[derive(Debug, Serialize, Deserialize)]
struct Firewall {
    name: String,
    host: String,
    port: Option<u16>,
    username: String,
    password: String,
    accept_invalid_certs: bool,
    encrypt_password: Option<String>,
}

// --- Entry point ---------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();

    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "firewalls.json".to_string());

    let config: Config = {
        let raw = fs::read_to_string(&config_path)
            .with_context(|| format!("Cannot read config file: {config_path}"))?;
        serde_json::from_str(&raw)
            .with_context(|| "Failed to parse config JSON")?
    };

    fs::create_dir_all(&config.output_dir)
        .with_context(|| format!("Cannot create output dir: {}", config.output_dir))?;

    // If any firewall uses "prompt" for encryption, ask once upfront
    let needs_prompt = config.firewalls.iter()
        .any(|fw| fw.encrypt_password.as_deref() == Some("prompt"));
    let prompted_enc_password = if needs_prompt {
        let pass = prompt_password("Backup encryption password: ")
            .context("Failed to read encryption password")?;
        let confirm = prompt_password("Confirm encryption password: ")
            .context("Failed to read encryption password confirmation")?;
        if pass != confirm {
            return Err(anyhow!("Encryption passwords do not match"));
        }
        Some(pass)
    } else {
        None
    };

    let mut resolved_firewalls: Vec<(String, String, Option<String>)> = Vec::new();
    for fw in &config.firewalls {
        let user = resolve(&fw.username)?;
        let pass = resolve(&fw.password)?;
        let enc = match fw.encrypt_password.as_deref() {
            Some("prompt") => prompted_enc_password.clone(),
            Some(v) => Some(resolve(v)?),
            None => None,
        };
        resolved_firewalls.push((user, pass, enc));
    }

    let mut success = 0;
    let mut failure = 0;

    for (fw, (username, password, enc_password)) in config.firewalls.iter().zip(resolved_firewalls.iter()) {
        print!("[{}] {} ... ", fw.name, fw.host);
        match backup_firewall(fw, username, password, enc_password.as_deref(), &config.output_dir).await {
            Ok(path) => {
                println!("OK -> {}", path.display());
                // Prune old backups
                match prune_backups(&config.output_dir, &fw.name, config.retain_count, config.retain_days) {
                    Ok(n) if n > 0 => println!("  pruned {n} old backup(s)"),
                    _ => {}
                }
                success += 1;
            }
            Err(e) => {
                println!("FAILED: {e:#}");
                failure += 1;
            }
        }
    }

    println!("\nDone: {success} succeeded, {failure} failed.");
    if failure > 0 {
        std::process::exit(1);
    }
    Ok(())
}

// --- Core backup logic ---------------------------------------------------

async fn backup_firewall(fw: &Firewall, username: &str, password: &str, enc_password: Option<&str>, output_dir: &str) -> Result<PathBuf> {
    let port = fw.port.unwrap_or(443);
    let base_url = format!("https://{}:{}", fw.host, port);

    let jar = Arc::new(Jar::default());
    let client = Client::builder()
        .cookie_provider(Arc::clone(&jar))
        .redirect(Policy::limited(5))
        .danger_accept_invalid_certs(fw.accept_invalid_certs)
        .timeout(Duration::from_secs(30))
        .use_rustls_tls()
        .build()?;

    // Step 1: GET login page for CSRF token
    let login_url = format!("{base_url}/index.php");
    let login_page = client
        .get(&login_url)
        .send()
        .await
        .context("Failed to reach login page")?
        .text()
        .await?;

    let csrf = extract_csrf(&login_page)
        .ok_or_else(|| anyhow!("CSRF token not found on login page"))?;

    // Step 2: POST credentials
    let params = [
        ("__csrf_magic", csrf.as_str()),
        ("usernamefld", username),
        ("passwordfld", password),
        ("login", "Login"),
    ];

    let login_body = client
        .post(&login_url)
        .form(&params)
        .send()
        .await
        .context("Login POST failed")?
        .text()
        .await?;

    if login_body.contains("Username or Password incorrect")
        || login_body.contains("Invalid username or password")
        || login_body.contains("name=\"usernamefld\"")
    {
        return Err(anyhow!("Authentication failed — check credentials"));
    }

    // Step 3: GET diag_backup.php for its CSRF token
    let backup_url = format!("{base_url}/diag_backup.php");
    let backup_page = client
        .get(&backup_url)
        .send()
        .await
        .context("Failed to reach backup page")?
        .text()
        .await?;

    let csrf2 = extract_csrf(&backup_page)
        .ok_or_else(|| anyhow!("CSRF token not found on backup page — session may not have established"))?;

    // Step 4: POST to download the full backup
    let enc = enc_password.unwrap_or("");
    let mut backup_params = vec![
        ("__csrf_magic", csrf2.as_str()),
        ("backuparea", ""),
        ("backupdata", "yes"),
        ("backupssh", "yes"),
        ("download", "Download configuration as XML"),
    ];
    if enc_password.is_some() {
        backup_params.push(("encrypt", "yes"));
        backup_params.push(("encrypt_password", enc));
        backup_params.push(("encrypt_password_confirm", enc));
    }

    let backup_resp = client
        .post(&backup_url)
        .form(&backup_params)
        .send()
        .await
        .context("Backup download request failed")?;

    let content_type = backup_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let xml_bytes = backup_resp.bytes().await.context("Failed to read backup response")?;

    if !content_type.contains("xml") && !content_type.contains("octet-stream") {
        return Err(anyhow!(
            "Unexpected content-type '{content_type}' — backup may not have downloaded"
        ));
    }

    if xml_bytes.is_empty() {
        return Err(anyhow!("Downloaded backup is empty"));
    }

    if enc_password.is_none() && !xml_bytes.starts_with(b"<?xml") && !xml_bytes.starts_with(b"<pfsense") {
        return Err(anyhow!("Downloaded content doesn't look like a pfSense config"));
    }

    // Step 5: Save to disk
    let timestamp = Local::now().format("%Y%m%d_%H%M%S");
    let ext = if enc_password.is_some() { "xml.enc" } else { "xml" };
    let filename = format!("{}_{}.{}", fw.name, timestamp, ext);
    let path = PathBuf::from(output_dir).join(&filename);
    fs::write(&path, &xml_bytes).with_context(|| format!("Failed to write {}", path.display()))?;

    // Step 6: Write SHA-256 hash file
    let hash = hex::encode(Sha256::digest(&xml_bytes));
    let hash_content = format!("{}  {}\n", hash, filename);
    let hash_path = path.with_extension(format!("{ext}.sha256"));
    fs::write(&hash_path, &hash_content)
        .with_context(|| format!("Failed to write hash file {}", hash_path.display()))?;

    Ok(path)
}

// --- Helpers -------------------------------------------------------------

fn extract_csrf(html: &str) -> Option<String> {
    let patterns = [
        r#"name=['"]__csrf_magic['"]\s+value=['"]([^'"]+)['"]"#,
        r#"value=['"]([^'"]+)['"]\s+name=['"]__csrf_magic['"]"#,
        r#"name=['"]__csrf_magic['"][^>]*value=['"]([^'"]+)['"]"#,
        r#"value=['"]([^'"]+)['"][^>]*name=['"]__csrf_magic['"]"#,
    ];
    for pattern in &patterns {
        if let Ok(re) = Regex::new(pattern) {
            if let Some(caps) = re.captures(html) {
                if let Some(m) = caps.get(1) {
                    return Some(m.as_str().to_string());
                }
            }
        }
    }
    None
}
