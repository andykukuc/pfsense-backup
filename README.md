# pfsense-backup

A Rust tool that automatically backs up pfSense firewall configurations and CyberPower UPS device configs over HTTPS. Supports optional AES-256-GCM encryption, SHA-256 integrity verification, and automatic pruning of old backups.

## Features

- Backs up one or more pfSense firewalls in a single run
- Backs up CyberPower UPS devices (X25519 key-exchange login flow)
- Optional AES-256-GCM encryption of backup files — prompted once at runtime
- SHA-256 hash file written alongside every backup for integrity checking
- Automatic pruning by count and age (`retain_count`, `retain_days`)
- Credentials stored as base64 or environment variables — never plaintext
- Single `backup.sh` wrapper to build and run both tools

## Requirements

- Rust 1.70+ (`cargo`)
- Network access to your pfSense / CyberPower devices
- `bash` (for `backup.sh`)

## Setup

**1. Clone and build:**
```bash
git clone git@github.com:andykukuc/pfsense-backup.git
cd pfsense-backup
cargo build --release
```

**2. Create your config files from the examples:**
```bash
cp firewalls.json.example firewalls.json
cp cyberpower.json.example cyberpower.json
```

**3. Edit `firewalls.json` with your firewall details:**
```json
{
  "output_dir": "./backups",
  "retain_count": 7,
  "retain_days": 30,
  "firewalls": [
    {
      "name": "pf1.yourdomain.com",
      "host": "192.168.1.1",
      "port": 443,
      "username": "base64:<base64-encoded-username>",
      "password": "base64:<base64-encoded-password>",
      "encrypt_password": "prompt",
      "accept_invalid_certs": true
    }
  ]
}
```

To base64-encode your credentials:
```bash
echo -n "yourusername" | base64
echo -n "yourpassword" | base64
```

## Usage

**Run everything (pfSense + UPS):**
```bash
./backup.sh
```

**Run pfSense only:**
```bash
./backup.sh pfsense
```

**Run UPS only:**
```bash
./backup.sh ups
```

**Run binaries directly:**
```bash
./target/release/pfsense-backup firewalls.json
./target/release/cyberpower-backup cyberpower.json
```

## Output

Backups are saved to the configured `output_dir`:
```
backups/
  pf1.yourdomain.com_20260514_020000.xml
  pf1.yourdomain.com_20260514_020000.xml.sha256
  pf1.yourdomain.com_20260514_020000.xml.enc       # if encryption enabled
```

Old backups beyond `retain_count` or `retain_days` are pruned automatically after each successful run.

## Credential Storage

Credentials support three formats in the JSON config:

| Format | Example | Description |
|--------|---------|-------------|
| `base64:` | `base64:YWt1a3Vj` | Base64-encoded value |
| `$VAR` | `$PF_PASSWORD` | Read from environment variable |
| plaintext | `mypassword` | Used as-is (not recommended) |

## Automating with cron

```cron
0 2 * * * /path/to/pfsense-backup/backup.sh >> /var/log/pfsense-backup.log 2>&1
```

## License

MIT
