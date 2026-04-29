# Adaptive SSRF Guardian

## Multi-Layer Detection and Prevention System for Cloud-Based SSRF Attacks

A production-quality research prototype that demonstrates, detects, and prevents Server-Side Request Forgery (SSRF) attacks using multiple intelligent detection layers.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        SSRF Guardian                             │
│                                                                  │
│  ┌─────────────┐   ┌──────────────────────────────────────────┐ │
│  │  Dashboard   │   │         Guardian Engine                  │ │
│  │  (HTML/JS)   │──▶│                                          │ │
│  └─────────────┘   │  ┌────────────┐  ┌───────────────────┐  │ │
│                     │  │Rule Engine │  │ Anomaly Detector  │  │ │
│  ┌─────────────┐   │  │(9 checks)  │  │ (3-factor score)  │  │ │
│  │ Flask App   │   │  └─────┬──────┘  └────────┬──────────┘  │ │
│  │ /fetch?url= │──▶│        │                   │             │ │
│  └─────────────┘   │  ┌─────▼───────────────────▼──────────┐  │ │
│                     │  │     Composite Risk Scorer (0-100)  │  │ │
│  ┌─────────────┐   │  └─────┬──────────────────────────────┘  │ │
│  │ Metadata    │   │        │                                  │ │
│  │ Server:8181 │   │  ┌─────▼──────┐  ┌───────────────────┐  │ │
│  └─────────────┘   │  │ Response   │  │ Session Tracker   │  │ │
│                     │  │ System     │◀─│ (IP/Session)      │  │ │
│  ┌─────────────┐   │  │ Escalation │  │ Classification    │  │ │
│  │  Honeypot   │   │  └────────────┘  └───────────────────┘  │ │
│  │ Endpoints   │   │                                          │ │
│  └─────────────┘   └──────────────────────────────────────────┘ │
│                                                                  │
│  ┌────────────────────┐  ┌──────────────────────────────────┐   │
│  │ Static Analyzer    │  │ SQLite Database (5 tables)       │   │
│  │ AST + Regex scan   │  │ logs, alerts, sessions, baseline │   │
│  └────────────────────┘  └──────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────┘
```

---

## Features

### Detection Layers
| Layer | Technique | Score Contribution |
|---|---|---|
| Rule Engine | Private IP, DNS rebinding, protocol, metadata, obfuscation | 35% |
| Anomaly Detector | New-domain penalty, internal-IP penalty, frequency deviation | 25% |
| Honeypot / Deception | Fake metadata, internal API, admin config traps | 25% |
| Session Tracker | Per-IP attempt counting, classification escalation | 15% |

### Response System (Escalation Matrix)
| Risk Score | Action |
|---|---|
| 0–25 (LOW) | Log only |
| 26–55 (MEDIUM) | Log + watchlist (or block if session is suspicious) |
| 56–85 (HIGH) | Block + flag session as malicious |
| 86–100 (CRITICAL) | Block + IP ban + credential rotation simulation |

---

## Setup

### Prerequisites
- Python 3.8+
- pip

### Installation

```bash
cd "d:\Other Folders\PTVA Project\Project"
pip install -r requirements.txt
```

### Running

**Terminal 1 — Fake Metadata Server:**
```bash
python metadata_server.py
```

**Terminal 2 — Main Application:**
```bash
python app.py
```

Open **http://127.0.0.1:5000/** in your browser.

---

## Test Cases

### 1. Normal Request (should be allowed)
```bash
curl "http://localhost:5000/fetch?url=https://httpbin.org/get"
```
Expected: ✅ Status 200, risk score ~0, level LOW.

### 2. SSRF Attack — Cloud Metadata (should be blocked in protected mode)
```bash
curl "http://localhost:5000/fetch?url=http://169.254.169.254/latest/meta-data/"
```
Expected: ⛔ Status 403, risk score ~95, level CRITICAL.

### 3. SSRF Attack — Internal Service
```bash
curl "http://localhost:5000/fetch?url=http://127.0.0.1:8181/latest/meta-data/iam/security-credentials/"
```
Expected: ⛔ Blocked, risk score ~80+, HIGH/CRITICAL.

### 4. Honeypot Trigger
```bash
curl "http://localhost:5000/fake-metadata"
```
Expected: Returns fake credentials but triggers CRITICAL alert + IP ban.

### 5. Protocol Attack
```bash
curl "http://localhost:5000/fetch?url=file:///etc/passwd"
```
Expected: ⛔ Blocked, risk score ~90.

### 6. Switch to Vulnerable Mode
```bash
curl -X POST "http://localhost:5000/api/mode" -H "Content-Type: application/json" -d "{\"mode\":\"vulnerable\"}"
curl "http://localhost:5000/fetch?url=http://169.254.169.254/latest/meta-data/"
```
Expected: ✅ Allowed (no protection), demonstrates vulnerability.

### 7. Repeated Attacks (Escalation Test)
Send the same SSRF attack 4+ times from the same IP. After threshold:
- Session classified as "malicious"
- IP gets temporarily banned
- Subsequent requests rejected immediately

---

## Dashboard Sections

| Section | Description |
|---|---|
| **Status Cards** | Total requests, blocked, alerts, honeypot hits, banned IPs |
| **URL Tester** | Interactive URL submission with quick-test buttons |
| **Risk Gauge** | Animated circular gauge showing composite score (0–100) with factor breakdown |
| **Request Logs** | Real-time table with URL, IP, risk score, level, and status |
| **Alerts Panel** | Security alerts with severity badges and details |
| **Attacker Sessions** | Tracked IPs with attempt counts, classification, and unban controls |
| **Top Attacked URLs** | Most frequently targeted endpoints |
| **Attack Timeline** | Bar chart of attack frequency over time |
| **Static Analysis** | On-demand source code scan for SSRF patterns |

---

## Project Structure

```
Project/
├── app.py                     # Main Flask application
├── metadata_server.py         # Fake cloud metadata server
├── database.py                # SQLite database layer (5 tables)
├── config.py                  # Central configuration
├── requirements.txt           # Dependencies
├── README.md                  # This file
├── guardian/
│   ├── __init__.py
│   ├── rule_engine.py         # 9-check rule-based detection
│   ├── anomaly_detector.py    # 3-factor anomaly scoring
│   ├── honeypot.py            # Deception module (3 fake endpoints)
│   ├── static_analyzer.py     # AST + regex code scanner
│   ├── session_tracker.py     # IP/session tracking + banning
│   ├── risk_scorer.py         # Composite risk scoring (0–100)
│   ├── response_system.py     # Escalation-based response
│   └── request_interceptor.py # Full detection pipeline orchestrator
├── templates/
│   └── dashboard.html         # Dashboard UI
└── static/
    ├── css/style.css           # Dark cybersecurity theme
    └── js/dashboard.js         # Real-time dashboard logic
```

---

## License

Academic project — for educational and research purposes only.
