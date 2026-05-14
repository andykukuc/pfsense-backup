use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Local;
use pfsense_backup::{prune_backups, resolve};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rand::RngCore;
use reqwest::{cookie::Jar, redirect::Policy, Client};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
use x25519_dalek::{EphemeralSecret, PublicKey};

// --- Configuration -------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct Config {
    output_dir: String,
    #[serde(default = "default_retain_count")]
    retain_count: usize,
    #[serde(default = "default_retain_days")]
    retain_days: u64,
    devices: Vec<Device>,
}

fn default_retain_count() -> usize { 7 }
fn default_retain_days() -> u64 { 30 }

#[derive(Debug, Serialize, Deserialize)]
struct Device {
    name: String,
    host: String,
    port: Option<u16>,
    username: String,
    password: String,
    accept_invalid_certs: bool,
}

// --- Entry point ---------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();

    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "cyberpower.json".to_string());

    let config: Config = {
        let raw = fs::read_to_string(&config_path)
            .with_context(|| format!("Cannot read config file: {config_path}"))?;
        serde_json::from_str(&raw)
            .with_context(|| "Failed to parse config JSON")?
    };

    fs::create_dir_all(&config.output_dir)
        .with_context(|| format!("Cannot create output dir: {}", config.output_dir))?;

    let mut resolved: Vec<(String, String)> = Vec::new();
    for dev in &config.devices {
        resolved.push((resolve(&dev.username)?, resolve(&dev.password)?));
    }

    let mut success = 0;
    let mut failure = 0;

    for (dev, (username, password)) in config.devices.iter().zip(resolved.iter()) {
        print!("[{}] {} ... ", dev.name, dev.host);
        match backup_device(dev, username, password, &config.output_dir).await {
            Ok(path) => {
                println!("OK -> {}", path.display());
                match prune_backups(&config.output_dir, &dev.name, config.retain_count, config.retain_days) {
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

async fn backup_device(dev: &Device, username: &str, password: &str, output_dir: &str) -> Result<PathBuf> {
    let port = dev.port.unwrap_or(443);
    let base_url = format!("https://{}:{}", dev.host, port);

    let jar = Arc::new(Jar::default());
    let client = Client::builder()
        .cookie_provider(Arc::clone(&jar))
        .redirect(Policy::limited(5))
        .danger_accept_invalid_certs(dev.accept_invalid_certs)
        .timeout(Duration::from_secs(30))
        .use_native_tls()
        .http1_only()
        // Keep connections alive — device may track session via TLS connection ID
        .build()?;

    // Step 1: GET /login.html — server sends X25519-Public-Key in response header
    let login_page_url = format!("{base_url}/login.html");
    let resp = client
        .get(&login_page_url)
        .header("Cache-Control", "no-store")
        .send()
        .await
        .context("Failed to reach login page")?;

    let server_pub_b64 = resp
        .headers()
        .get("X25519-Public-Key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("Server did not send X25519-Public-Key header"))?
        .to_string();
    let login_html_body = resp.text().await.unwrap_or_default();
    eprintln!("[debug] login.html body:\n{login_html_body}");

    // Step 2: Build URL-encoded payload (matching JS encodeURIComponent)
    let payload = format!(
        "username={}&password={}&action=login",
        utf8_percent_encode(username, NON_ALPHANUMERIC),
        utf8_percent_encode(password, NON_ALPHANUMERIC)
    );

    // Step 3: Generate ephemeral X25519 key pair
    let mut rng = rand::thread_rng();
    let ephemeral_secret = EphemeralSecret::random_from_rng(&mut rng);
    let ephemeral_pub = PublicKey::from(&ephemeral_secret);

    // Step 4: Decode server public key and compute X25519 shared secret
    let server_pub_bytes = B64.decode(&server_pub_b64)
        .context("Failed to decode server X25519 public key")?;
    let server_pub_arr: [u8; 32] = server_pub_bytes
        .try_into()
        .map_err(|_| anyhow!("Server public key is not 32 bytes"))?;
    let shared_secret = ephemeral_secret.diffie_hellman(&PublicKey::from(server_pub_arr));

    // Step 5: Derive AES-256 key from shared secret via SHA-256
    let aes_key = Sha256::digest(shared_secret.as_bytes());

    // Step 6: Generate 12-byte nonce and encrypt with AES-256-GCM (128-bit tag)
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), payload.as_bytes())
        .map_err(|e| anyhow!("AES-GCM encryption failed: {e}"))?;

    // Step 7: POST encrypted payload as JSON to login_pass.cgi
    let body = json!({
        "ephemeral_pub": B64.encode(ephemeral_pub.as_bytes()),
        "nonce":         B64.encode(&nonce_bytes),
        "ciphertext":    B64.encode(&ciphertext)
    });

    let login_cgi_url = format!("{base_url}/login_pass.cgi");
    let login_resp = client
        .post(&login_cgi_url)
        .header("Referer", &login_page_url)
        .json(&body)
        .send()
        .await
        .context("POST to login_pass.cgi failed")?;

    let login_status = login_resp.status();
    if !login_status.is_success() {
        let body_text = login_resp.text().await.unwrap_or_default();
        eprintln!("[debug] login_pass.cgi HTTP {login_status}: {body_text}");
        return Err(anyhow!("Login request failed with HTTP {login_status}"));
    }

    eprintln!("[debug] login_pass.cgi headers: {:?}", login_resp.headers());
    let login_text = login_resp.text().await.context("Failed to read login_pass.cgi response")?;
    eprintln!("[debug] login_pass.cgi response: {login_text}");

    let login_data: serde_json::Value = serde_json::from_str(&login_text)
        .context("Failed to parse login_pass.cgi response as JSON")?;

    let redirect = login_data["redirect"]
        .as_str()
        .ok_or_else(|| anyhow!("Login failed — no redirect in response (wrong credentials?)"))?;

    // Step 8: Visit login_pass.html (like a browser following the redirect), then
    // immediately poll login_counter.html (no delay before first stap=0 poll, as in JS).
    let lph_url = if redirect.starts_with("http") { redirect.to_string() }
                  else { format!("{base_url}{redirect}") };
    if let Ok(r) = client.get(&lph_url).send().await { r.text().await.ok(); }

    let counter_base = format!("{base_url}/login_counter.html");
    let login_cgi_final = format!("{base_url}/login.cgi?action=LOGIN&save_cookie=on");

    // stap=0 immediately (no delay)
    let auth_type = client.get(format!("{counter_base}?stap=0")).send().await
        .ok()
        .and_then(|r| {
            let v = r.headers().get("auth_type").and_then(|v| v.to_str().ok()).unwrap_or("0").to_string();
            Some(v)
        })
        .unwrap_or_else(|| "0".to_string());
    eprintln!("[debug] stap=0 auth_type={auth_type}");

    // stap=1 immediately
    if let Ok(r) = client.get(format!("{counter_base}?stap=1")).send().await {
        eprintln!("[debug] stap=1 ok");
        r.text().await.ok();
    }

    // stap=2: poll with 2000ms delay, up to timeout attempts
    let mut auth_done = false;
    let mut timeout_count = 0u32;
    let max_attempts = 50u32; // ~100 seconds max
    loop {
        tokio::time::sleep(Duration::from_millis(2000)).await;
        match client.get(format!("{counter_base}?stap=2")).send().await {
            Ok(r) => {
                let auth_state = r.headers().get("auth_state")
                    .and_then(|v| v.to_str().ok()).unwrap_or("0").to_string();
                let timeout_hdr: u32 = r.headers().get("timeout")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(max_attempts);
                eprintln!("[debug] stap=2 attempt={timeout_count} auth_state={auth_state} timeout_limit={timeout_hdr}");
                r.text().await.ok();
                if auth_state != "0" {
                    auth_done = true;
                    break;
                }
                if timeout_count >= timeout_hdr || timeout_count >= max_attempts {
                    eprintln!("[debug] stap=2 timeout reached, proceeding");
                    break;
                }
                timeout_count += 1;
            }
            Err(e) => {
                eprintln!("[debug] stap=2 attempt={timeout_count} err: {e}");
                timeout_count += 1;
                if timeout_count >= max_attempts { break; }
            }
        }
    }
    eprintln!("[debug] auth_done={auth_done}");

    // login.cgi finalizes the session (JS redirects here regardless of auth_state)
    match client.get(&login_cgi_final).send().await {
        Ok(r) => {
            eprintln!("[debug] login.cgi final: status={} headers={:?}", r.status(), r.headers());
            let txt = r.text().await.unwrap_or_default();
            if !txt.contains("UPS Remote Management | Login") {
                eprintln!("[debug] login.cgi returned AUTHENTICATED page!");
            } else {
                eprintln!("[debug] login.cgi still returning login page");
            }
        }
        Err(e) => eprintln!("[debug] login.cgi final err: {e}"),
    }

    // Step 9: Download config backup
    let backup_url = format!("{base_url}/config.cgi");
    let backup_resp = client
        .get(&backup_url)
        .send()
        .await
        .context("Backup download request failed")?;

    let content_type = backup_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let conf_bytes = backup_resp.bytes().await.context("Failed to read backup response")?;

    if conf_bytes.is_empty() {
        return Err(anyhow!("Downloaded backup is empty"));
    }

    if content_type.contains("text/html")
        || conf_bytes.starts_with(b"<!DOCTYPE")
        || conf_bytes.starts_with(b"<html")
    {
        let snippet: String = String::from_utf8_lossy(&conf_bytes).chars().take(500).collect();
        eprintln!("\n[debug] Got HTML instead of config:\n{snippet}\n");
        return Err(anyhow!(
            "Unexpected HTML response — backup URL may differ (content-type: {content_type})"
        ));
    }

    // Step 10: Save to disk
    let timestamp = Local::now().format("%Y%m%d_%H%M%S");
    let filename = format!("{}_{}.conf", dev.name, timestamp);
    let path = PathBuf::from(output_dir).join(&filename);
    fs::write(&path, &conf_bytes)
        .with_context(|| format!("Failed to write {}", path.display()))?;

    // Step 11: Write SHA-256 hash file
    let hash = hex::encode(Sha256::digest(&conf_bytes));
    let hash_content = format!("{}  {}\n", hash, filename);
    let hash_path = path.with_extension("conf.sha256");
    fs::write(&hash_path, &hash_content)
        .with_context(|| format!("Failed to write hash file {}", hash_path.display()))?;

    Ok(path)
}
