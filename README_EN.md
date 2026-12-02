<p align="center"><img src="logo.png" alt="SenseMind" width="220"></p>

<h1 align="center">SenseMind</h1>

<p align="center"><strong>A self-hosted AI SOC platform</strong><br>
Generic detection rule sets are large in scale, and floods of noisy alerts bury real threats and drain triage effort. SenseMind correlates Suricata alerts, Zeek protocol context, and historical events, using AI to filter high-confidence alerts and reconstruct attack activity; confirmed attacks become local detection rules tailored to the local network environment, reviewed against historical traffic for false positives and hot-reloaded, so detection capability keeps growing with the traffic it sees.</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT">
  <img src="https://img.shields.io/badge/docker-compose%20v2-2496ED?logo=docker&logoColor=white" alt="Docker Compose">
  <img src="https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Suricata%20%7C%20Zeek-latest-005571" alt="Suricata | Zeek">
  <img src="https://img.shields.io/badge/ELK-8.19.16-005571" alt="ELK 8.19.16">
</p>

<p align="center">
  <a href="README.md"><b>简体中文</b></a> | <b>English</b>
</p>

---

An individual alert often shows only one part of an attack. SenseMind uses AI to correlate and triage alerts into a full attack storyline, making events that deserve attention easier to spot and follow up; it also supports response actions such as email alerting and automatic firewall blocking. Self-hosted and focused on network detection and triage, SenseMind is not intended to replace a full enterprise SIEM. See the [Device Integration Guide](DEVICE_INTEGRATION.md) for supported devices and response methods.

## How it works

The core is a closed loop: **detect → correlate → triage → retain a rule**. A confirmed attack yields not only an investigation result but also a local detection rule that stays active.

1. **Traffic collection**: Suricata emits alerts and payloads, Zeek emits protocol metadata, and the two are correlated through Community ID.
2. **Tagging and dispatch**: Logstash tags alerts with the 14 SOC categories and maps them to MITRE ATT&CK tactics; alerts that fall into key categories are pushed to the AI Analysis Center automatically.
3. **AI triage**: five stages run in sequence — normalization → triage → dynamic correlation queries → RAG knowledge augmentation → verdict. Correlation covers three dimensions (exact Community ID correlation, source/destination IP time-window correlation, and 24-hour alert history), reconstructing the full chain of an attack across Suricata and Zeek.
4. **Rule generation and loading**: once an attack is confirmed, the AI generates the corresponding Suricata rule (precise HTTP sticky-buffer matching plus dynamic address groups), writes it into the rule pool and hot-reloads it. No engine restart is required.
5. **Rule retention**: only rules that pass the replay review are kept, so detection capability keeps accumulating.

Examples of locally generated rules:

```suricata
alert tcp any any -> any any (msg:"log4j：Log4Shell JNDI LDAP 注入远程代码执行漏洞利用"; flow:established,to_server; content:"${jndi:ldap://"; nocase; sid:93134; rev:1;)

alert http any any -> any any (msg:"auth bypass：Swagger UI API 文档未授权访问探测"; flow:established,to_server; http.uri; content:"swagger-ui"; nocase; sid:93152; rev:2;)
```

Beyond alerts matched by rules, SenseMind also provides a **semantic detection engine**: keyword matching + 5-layer recursive decoding (URL / HTML / Base64 / Hex) + syntax analysis (SQL comment stripping, shell command parsing, path normalization, XSS tag detection). The engine makes no LLM calls; it catches encoded bypasses and obfuscated attacks.

<p align="center">
  <img src="告警研判.png" alt="AI triage detail" width="100%">
  <br><sub>AI triage detail: attack confirmation, pivot analysis, remediation advice, highlighted payload matches</sub>
</p>

<p align="center">
  <img src="监控中心.png" alt="Monitoring dashboard" width="100%">
  <br><sub>Monitoring dashboard: SOC attack categories, verdict distribution, detection sources</sub>
</p>

<p align="center">
  <img src="联动外发.png" alt="Outbound response" width="100%">
  <br><sub>Outbound response: email alerting, automated blocking of attacking IPs, IP allowlist, response log</sub>
</p>

## Getting started

### Requirements

- Docker Engine + Docker Compose V2
- `curl`, `jq`, `unzip`, `openssl`, `ethtool`
For low-volume deployments, **4 CPU cores** is a recommended starting point. If fewer than 16 cores are available, remove the af-packet `threads: 16` entry from `suricata/patch_yaml.py` (the `("set", ["af-packet"], "threads", "16", ...)` line).
- A Linux host able to receive the traffic to be inspected. **The capture interface must be connected to a SPAN port, an optical splitter, or a network TAP.**

### Reference configuration (10 Gbps internal mirrored traffic)

The following is one real deployment serving **10 Gbps of mirrored internal traffic**; it is a capacity reference for high-volume scenarios, not a minimum requirement for SenseMind.
Measured CPU and memory peaks in this environment stayed below 50%.

| Item | Configuration | Measured usage |
|------|---------------|----------------|
| CPU | Intel Xeon Silver 4210R (40 threads) | about 13.4% on average (peak 23.9%) |
| Memory | 62 GiB | about 41.1% on average (about 26 GB; peak 47.0%) |
| System disk | 1.1 TB (single `sda`, LVM volume group `ubuntu-vg`) | 49% used, of which the Elasticsearch volume takes about 367 GB |
| Capture NIC | 10 Gb full duplex | — |

This environment retains alert logs for 180 days. Disk usage is dominated by raw logs (7-day default retention); it can be reduced by lowering **raw log retention days** under Settings.

Related parameters: Suricata runs af-packet with 16 threads and memcap values of flow 2 GiB / stream 4 GiB / reassembly 8 GiB; Elasticsearch uses `-Xms2g -Xmx2g` and Logstash `-Xms4g -Xmx4g` (set in `docker-compose.yml`).

### Deployment

```bash
git clone https://github.com/monstertsl/SenseMind.git
cd SenseMind
sudo bash deploy.sh <interface>   # capture interface, e.g. eno1np0, ns192
```

`deploy.sh` configures the NIC, generates certificates, bootstraps the password, updates rules and starts the full stack. The first run pulls images, so it takes as long as the network allows.

### Probe deployment

> Note: probes are only needed in multi-node scenarios; a standalone deployment (the `deploy.sh` one-command setup above) already includes the capture stack — skip this section.

**1. Center side: issue the enrollment credentials**

In the center web UI, open `Device Management` and click "Add Probe" to get a one-time enrollment token (valid for 24h).

**2. Probe side: run the deployment**

```bash
sudo bash deploy-probe.sh <interface> <center_addr> <token>
# Example: sudo bash deploy-probe.sh ens192 192.168.1.10 xxxxxx
```

The script handles the mirror-port configuration, mTLS client certificate generation and registration, and starts the full container stack. It is idempotent: re-run it after changing the center address or certificates. Once registered, the probe shows as online under `Device Management`; rule updates and log retention changes are pushed automatically from the center afterwards.

### Sign-in

| Service | URL | Credentials |
|---------|-----|-------------|
| SenseMind | `https://<IP>:8080` | `admin` / `ELASTIC_PASSWORD` from `.env` |

```bash
cat .env | grep ELASTIC_PASSWORD
```

### Ports

| Port | Purpose | Exposure |
|------|---------|----------|
| 8080 | Web console (HTTPS) | all interfaces |
| 5044 | Logstash Beats input | all interfaces (probe access) |
| 9090 | AI Analysis Center API | 127.0.0.1 only |
| 9091 | alert-responder API | Docker network only |
| 9200 | Elasticsearch | 127.0.0.1 only |
| 5432 | PostgreSQL | 127.0.0.1 only |

Both 8080 and 5044 need to be reachable externally (probe-side Filebeat reports to `<center_addr>:5044`; like 8080, it listens on all interfaces). 5044 uses TLS + mandatory mTLS by default and only accepts probe client certificates signed by the center (the certificate acts as an allowlist); optionally restrict source IPs to the probes via a firewall.

### LLM configuration

```
Settings > Integrations > LLM model
```

Any OpenAI-compatible endpoint works (vLLM / DashScope included).

## Architecture

```
                                       ┌───>Suricata eve.json / Zeek logs
                                       │               │
                                       │    Filebeat (waits for Logstash readiness)
                                       │               │
                                       │         Logstash main pipeline
                                       │    field trimming / ECS mapping / SOC tagging
                                       │               │
                                       │          ┌────┴────┐
                                       │          │         │
                                       │      all→ES    matched→AI push pipeline
                                       │      soc-*         │
                                       │             AI Analysis Center (5-stage chain)
                                       └───< rule generation
                                                       │
                                           results written back to ES (soc-ai-*)
                                                       │
                                                  SenseMind web console
```

## The 14 SOC categories

| Category | MITRE | Coverage |
|----------|-------|----------|
| 01 Web application attacks | T1190 | SQL injection / XSS / RCE / file upload |
| 02 Authentication attacks | T1110 | brute force / weak credentials / credential stuffing |
| 03 Scanning and probing | T1046 | port scans / vulnerability scanners |
| 04 Exploit attempts | T1068 | Log4j / Struts2 / Fastjson |
| 05 Malicious C2 traffic | T1071 | trojans / beacons / DGA / Cobalt Strike |
| 06 Lateral movement | T1021 | SMB / RDP / PsExec |
| 07 Data exfiltration | T1041 | anomalous uploads / outbound data transfer |
| 08 Tunneling | T1572 | DNS tunneling / ICMP tunneling |
| 09 DDoS | T1498 | SYN flood / HTTP flood |
| 10 Host attacks | T1055 | privilege escalation / credential theft |
| 11 Command execution | T1059 | PowerShell / shell / macros |
| 12 LOLBins | T1218 | certutil / bitsadmin / mshta |
| 13 Information disclosure | T1552 | .git / .env / source-code exposure |
| 14 Malicious files | T1204 | trojans / ransomware / RATs |

## Project structure

```
SenseMind/
├── deploy.sh                    # one-command deployment script
├── deploy-probe.sh              # probe deployment script (multi-node)
├── remove.sh                    # full cleanup script
├── docker-compose.yml           # full-stack orchestration
├── docker-compose-probe.yml     # probe orchestration (multi-node)
├── DEVICE_INTEGRATION.md        # device integration guide (supported devices, configuration, adding your own)
├── certs/                       # ES SSL certificates (generated)
├── filebeat/                    # Filebeat collection config (filebeat.yml / filebeat-probe.yml for probes)
├── logstash/
│   ├── logstash.conf            # main pipeline
│   ├── ai-push.conf             # AI push pipeline
│   └── soc_categories.json      # SOC category mapping
├── suricata/
│   ├── combined.rules           # custom rules
│   └── patch_yaml.py            # idempotent suricata.yaml patching script
├── zeek/
│   └── zeek-log-filter.zeek     # Zeek log filter script (keeps conn/http only)
├── probe-agent/                 # probe agent container (health collection, reporting, config delivery, log rotation)
├── scripts/
│   └── suri_monitor.py          # troubleshooting script: sampling monitor
├── ai-analyzer/
│   ├── config.yaml              # LLM / ES / knowledge base / Suricata / dedup config
│   ├── knowledge/               # RAG knowledge base (MITRE + SOC playbooks)
│   └── app/                     # FastAPI + LangChain 5-stage chain
├── alert-responder/             # Response service: email alerts, firewall device scripts, auto blocking
└── web/                         # Vue 3 frontend (monitoring / analysis / logs / alert outbound / settings)
```

`ai-analyzer/knowledge` ships with a basic RAG knowledge base only; it needs maintenance to keep detection accuracy up.

## Tech stack

| Component | Version |
|-----------|---------|
| Elasticsearch / Logstash / Filebeat | 8.19.16 |
| Suricata / Zeek | latest |
| AI Analysis Center | Python 3.12 + LangChain + FastAPI |
| Web frontend | Vue 3 + TypeScript + Pinia + Element Plus |
| Data store | PostgreSQL 16 |

## Routine operations

```bash
# Hot-reload rules (after editing a rule file)
sudo docker exec suricata suricatasc -c reload-rules

# Inspect AI-generated rules
cat /data/suricata/lib/rules/local.rules
```

To manually trigger AI analysis for an alert, use the **AI Analysis** button in the log detail drawer of the web console (Logs center); the endpoint requires an authenticated session.

Rule files live in `/data/suricata/lib/rules/` on the host (`/var/lib/suricata/rules/` in the container). Only `combined.rules` and `local.rules` are loaded. To add a separate rule file, list it under `rule-files` in `/data/suricata/etc/suricata.yaml`, then validate and hot-reload:

```bash
sudo docker exec suricata suricata -T -c /etc/suricata/suricata.yaml
```

### Sampling and troubleshooting

```bash
# -i specifies the capture interface (same as at deployment); samples once every 120s by default
sudo python3 scripts/suri_monitor.py -i eno1np0

# Custom interval and output directory (default /tmp/sensemind-monitor/)
sudo python3 scripts/suri_monitor.py -i eno1np0 60 /tmp/suri-mon
```

The output directory contains `suri_monitor.csv` and a same-named `.md` (directly viewable). A sampling interval of 60s or more is recommended.

## Common issues

The cases below can all be handled from the command line. `sensemind-postgres` and `ai-analyzer` are the default container names.

### Alerts are coming in, but the AI Analysis Center is empty

An alert's `msg` must match a category keyword in `logstash/soc_categories.json`; only then does it carry the `soc.matched` tag and get pushed to the AI Analysis Center. Keep this in mind when naming `msg` in custom rules.

### Show the current web allowlist

```bash
sudo docker exec sensemind-postgres psql -U postgres -d sensemind \
  -c "SELECT allowed_login_ips FROM system_config WHERE id=1;"
```

### Clear the web allowlist (allow all IP addresses)

```bash
sudo docker exec sensemind-postgres psql -U postgres -d sensemind \
  -c "UPDATE system_config SET allowed_login_ips='' WHERE id=1;"
```

### Set the web allowlist to the correct IP address

```bash
sudo docker exec sensemind-postgres psql -U postgres -d sensemind \
  -c "UPDATE system_config SET allowed_login_ips='IP地址' WHERE id=1;"
```

### Show user status

```bash
docker exec -it sensemind-postgres psql -U postgres -d sensemind -c \
  "SELECT id, username, role, is_active, (totp_secret_encrypted IS NOT NULL) AS totp_enabled, failed_login_attempts, auth_mode, last_login_at FROM users;"
```

### Reset a user password

Replace `newpassword` with the password you want to set:

```bash
docker exec -i ai-analyzer python << 'EOF'
from app.core.auth import hash_password
from app.core.database import SessionLocal
from app.db_models.user import User
from sqlalchemy import update
h = hash_password('newpassword')
with SessionLocal() as db:
    result = db.execute(update(User).where(User.username=='admin').values(password_hash=h))
    db.commit()
    print(f'密码已重置，影响行数: {result.rowcount}')
EOF
```

### Unlock a disabled account

An account is disabled automatically once failed sign-ins reach the limit (5 by default):

```bash
docker exec -it sensemind-postgres psql -U postgres -d sensemind -c \
  "UPDATE users SET failed_login_attempts=0, is_active=true WHERE username='admin';"
```

### One-shot reset (password + unlock + disable TOTP)

The most common situation — forgotten password, locked account and lost TOTP device — fixed with one command. The password is reset to `admin123`:

```bash
docker exec -i ai-analyzer python << 'EOF'
from app.core.auth import hash_password
from app.core.database import SessionLocal
from app.db_models.user import User
from sqlalchemy import update
h = hash_password('admin123')
with SessionLocal() as db:
    result = db.execute(update(User).where(User.username=='admin').values(
        password_hash=h, failed_login_attempts=0, is_active=True,
        totp_secret_encrypted=None, auth_mode='PASSWORD_ONLY'
    ))
    db.commit()
    print(f'已重置 admin 用户，影响行数: {result.rowcount}')
EOF
```

### Disable TOTP / switch to password-only mode

If an account is set to TOTP-only or password + TOTP and the TOTP device is lost, clear the TOTP secret and switch the account back to password-only mode:

```bash
docker exec -it sensemind-postgres psql -U postgres -d sensemind -c \
  "UPDATE users SET totp_secret_encrypted=null, auth_mode='PASSWORD_ONLY' WHERE username='admin';"
```

### Create a new administrator

When no administrator account can be recovered, create a new one (password `admin123`):

```bash
docker exec -i ai-analyzer python << 'EOF'
from app.core.auth import hash_password
from app.core.database import SessionLocal
from app.db_models.user import User
from sqlalchemy import select
h = hash_password('admin123')
with SessionLocal() as db:
    existing = db.execute(select(User).where(User.username=='newadmin')).scalar_one_or_none()
    if existing:
        print('用户 newadmin 已存在')
    else:
        db.add(User(
            username='newadmin', password_hash=h, role='admin',
            auth_mode='PASSWORD_ONLY', is_active=True, failed_login_attempts=0
        ))
        db.commit()
        print('已创建管理员 newadmin，密码: admin123')
EOF
```

### Enable / disable a user

```bash
# Enable a disabled user manually
docker exec -it sensemind-postgres psql -U postgres -d sensemind -c \
  "UPDATE users SET is_active=true WHERE username='admin';"

# Disable a user manually
docker exec -it sensemind-postgres psql -U postgres -d sensemind -c \
  "UPDATE users SET is_active=false WHERE username='test';"
```

## Full cleanup

```bash
# Center node (run from repo root)
sudo bash remove.sh

# Probe node (run from probe repo directory)
sudo bash remove.sh probe
```

Removes containers, networks, data volumes, local data and certificates (downloaded images are kept).

## Contributing

Issues and pull requests are welcome. When reporting a problem, include your deployment method, capture interface type (SPAN / TAP), Suricata version and the relevant logs so it can be reproduced.

If this project is useful to you, a Star is appreciated.

## Reference implementations

Multi-vendor device API integration referenced the following open-source projects (protocol reference only; the drivers in this project are rewritten against each vendor's official API documentation):

- NSFOCUS NF firewall REST API: [HaoNan-0331/nsf-firewall-api-skill](https://github.com/HaoNan-0331/nsf-firewall-api-skill)
- Sangfor AF API: [NAXG/sangfor-af-api](https://github.com/NAXG/sangfor-af-api)

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.
