# Aegis — Incident Reconstruction System

> Most security tools tell you *what* happened. Aegis tells you *what it means*.

---

## The Problem

When a system is attacked, logs capture individual events — not stories.

A brute force attempt, a successful login, and a privilege escalation are three
separate log lines. A human analyst connects them into one incident. Aegis does
this automatically.

**Traditional monitoring:**
```
10:14:05  Failed password for root from 192.168.56.104
10:14:06  Failed password for root from 192.168.56.104
...×40
10:15:11  Accepted password for msfadmin from 192.168.56.104
10:15:23  sudo: msfadmin : COMMAND=/usr/bin/whoami
```
Result: 43 separate low-priority alerts.

**Aegis reconstruction:**
```
INCIDENT — Brute Force Login Followed by Privilege Escalation
Severity  : CRITICAL
Source IP : 192.168.56.104
Duration  : 66 seconds

An attacker at 192.168.56.104 launched a sustained brute force attack
against the SSH service, generating 40 failed authentication attempts
before successfully compromising the root account. Within 12 seconds
of gaining access, the attacker executed a privileged command via sudo,
confirming post-compromise privilege escalation.
```
Result: One structured incident, one narrative, one timeline.

---

## How It Works

```
Metasploitable auth.log                Suricata fast.log
        │                                      │
        ▼                                      ▼
Remote Log Reader                    Suricata Log Reader
        │                                      │
        └──────────────────┬───────────────────┘
                           ▼
                    Auth / Suricata Parser
                           │
                           ▼
                    Session Tracker
               (enriches events with source IP)
                           │
                           ▼
                      Event Store
                   data/events.json
                           │
                           ▼
               Reconstruction Engine
            (generic, data-driven chain matching)
                           │
                           ▼
                    Incident Store
                 data/incidents.json
                           │
                           ▼
                    AI Narrator
              (Ollama + qwen2.5:1.5b, local)
                           │
                           ▼
                  Flask API + Dashboard
                    localhost:5000
```

---

## Attack Chains Detected

| Chain | Severity | Data Sources |
|-------|----------|--------------|
| Brute Force Login → Privilege Escalation | CRITICAL | auth.log |
| Reconnaissance → Brute Force Attempt | HIGH | Suricata + auth.log |
| Reconnaissance → Successful Access | HIGH | Suricata + auth.log |
| Login → User Switch (su) | MEDIUM | auth.log |
| Reconnaissance Activity | MEDIUM | Suricata |

All chains are defined as data in `engine/chain_rules.py` — adding a new
pattern requires no changes to the engine code.

---

## Screenshots

### Live Dashboard
![Dashboard](docs/screenshots/dashboard.png)

### Incident Detail with AI Narrative
![Narrative](docs/screenshots/narrative.png)

### Attack Timeline
![Timeline](docs/screenshots/timeline.png)

---

## Demo

[![Watch the demo](docs/screenshots/dashboard.png)](https://youtube.com/your-link-here)

Or run the guided simulation yourself:

```bash
./simulate/attack_sim.sh
```

The interactive simulation script guides the user through each attack stage,
opens SSH sessions automatically, explains every step being performed, and
allows the dashboard to reconstruct all five attack chains in real time.

---

## Setup

**Requirements:** Kali Linux, Metasploitable 2 (VirtualBox/VMware),
Python 3.10+

### 1. Clone and install

```bash
git clone <repository-url>
cd aegis
pip install -r requirements.txt
```

### 2. Install Ollama and pull the model

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:1.5b
```

### 3. Ensure SSH password authentication is enabled

Aegis detects successful SSH logins by monitoring authentication logs.
For the demonstration, use password-based SSH authentication to generate
`SSH_SUCCESS_LOGIN` events.
```

### 4. Start Suricata

```bash
sudo suricata -i eth1 -l /var/log/suricata/ -D
```

### 5. Start Aegis

```bash
python3 main.py
```

Open `http://localhost:5000` in your browser.

### 6. Run the attack simulation

```bash
./simulate/attack_sim.sh
```

---

## Why the Design Decisions Matter

**Generic correlation engine, not hardcoded detection**
Attack chains are defined as structured data in `chain_rules.py`. The
`match_chain()` function evaluates any chain definition against the event
stream — adding a new attack pattern means adding a dictionary entry,
not writing detection code.

**Session-aware IP enrichment**
Auth.log events like `SUDO_EXECUTION` and `USER_SWITCH` don't carry a
source IP. `SessionTracker` propagates the source IP from the preceding
`SSH_SUCCESS_LOGIN` onto these events, making source-IP-based chain
linking work correctly across event types.

**Local LLM, no external dependencies**
Ollama runs entirely on the local machine. No API keys, no internet
requirement, no data leaving the host — appropriate for a security tool
processing potentially sensitive log data.

**Reconstruction over alerting**
Aegis does not generate alerts for individual events. It waits until a
complete attack sequence is detected, then produces a single structured
incident. This is why it can write a coherent narrative — by the time
the narrator runs, the full context of the attack is known.

---

## Known Limitations

- Rule-based detection: Aegis matches predefined patterns. Novel attack
  techniques not covered by the five chain rules will not be detected.

- The `any_order` stage matcher is slightly permissive — it can match
  reconnaissance events that appear within the time window regardless of
  strict ordering relative to subsequent stages. This does not affect
  correctness in controlled lab environments.

- `events.json` grows unbounded during long sessions. Log rotation is
  a planned improvement.

- Narrative generation using `qwen2.5:1.5b` occasionally produces
  imprecise summaries. A model evaluation pass comparing multiple local
  models is planned as a post-completion optimization.

---

## Project Structure

```
aegis/
├── api/                  Flask API (events, incidents endpoints)
├── dashboard/            Web UI (HTML, CSS, JS)
├── data/                 Runtime data (events.json, incidents.json)
├── docs/                 Architecture documentation and screenshots
├── engine/               Correlation engine and chain definitions
├── narrator/             Ollama integration for narrative generation
├── parser/               Log parsers, readers, session tracker
├── simulate/             Guided attack simulation script
├── tests/                Unit and integration tests
└── main.py               Single entry point — starts everything
```

---

## Tech Stack

Python · Flask · Suricata · Ollama (qwen2.5:1.5b) · HTML · CSS · JavaScript · Kali Linux · Metasploitable 2

---

## Planned Improvements

- MITRE ATT&CK technique mapping per detected chain
- Incident export as structured report (PDF/JSON)
- Optional SQLite backend for larger deployments while retaining
  JSON storage for lightweight local usage
- Multi-host monitoring support
- Docker deployment for easier setup

---

## Author

Built as a cybersecurity portfolio project.

`raoharshrajsingh009@gmail.com`
[LinkedIn](https://linkedin.com/in/hsr009) · [GitHub](https://github.com/HSR-009)
