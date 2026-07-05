# Aegis — Real-Time Incident Reconstruction System

## 📌 Description

Aegis is a security tool that reconstructs multi-stage attack incidents from raw, disconnected log data. Instead of surfacing individual alerts from `auth.log` and Suricata one at a time, Aegis correlates related events — e.g., a brute-force SSH login followed by privilege escalation — into a single incident with a plain-English narrative, generated entirely on-host by a local LLM.

Built and tested against a Kali Linux attacker / Metasploitable 2 target lab setup.

## 🛠️ Features

- **Correlation engine** — attack chains (e.g., brute-force login → privilege escalation, reconnaissance → successful access) are defined as structured data rather than hardcoded rules, so new patterns can be added without new detection logic per pattern. Detects 5 verified attack chains out of the box.
- **SessionTracker** — propagates source IPs from SSH login events onto downstream `auth.log` events (sudo execution, user switching) that don't natively carry an IP, enabling accurate cross-event correlation.
- **On-host LLM narratives** — uses a local Ollama model (`qwen2.5:1.5b`) to auto-generate plain-English incident summaries. No external API calls and no log data ever leaves the machine — a deliberate design choice given the sensitivity of the data.
- **Live dashboard** — a Flask-based web UI for real-time visualization of reconstructed incidents, attack timelines, and severity.

## 🧱 Tech Stack

Python · Flask · Suricata · Ollama (qwen2.5:1.5b) · Kali Linux · Metasploitable 2

## ⚙️ How It Works

1. Suricata monitors network traffic and writes alerts (EVE JSON).
2. Aegis tails `auth.log` and Suricata's alert feed in parallel.
3. Events are matched against structured attack-chain definitions; SessionTracker fills in missing IP context across related `auth.log` lines.
4. When a chain is completed, Aegis bundles the matching events into a single incident object and asks the local LLM to summarize it in plain English.
5. The Flask dashboard renders the incident list, timeline, and severity in real time.

## 🚀 Usage

> Adjust paths/commands below to match your actual entrypoint and config file names in the repo.

```bash
# 1. Clone the repo
git clone https://github.com/HSR-009/Aegis.git
cd Aegis

# 2. Install dependencies
pip install -r requirements.txt

# 3. Make sure Ollama is running locally with the model pulled
ollama pull qwen2.5:1.5b

# 4. Point Aegis at your auth.log and Suricata eve.json (see config)
#    e.g. edit config.py or .env with the correct paths

# 5. Run the app
python app.py
```

Then open `http://localhost:5000` (or your configured port) to view the dashboard.

## 📸 Screenshots

[Click to see screenshots](Aegis/docs/screenshots)

## 🔒 Notes

This is a lab/learning project built against a controlled Kali Linux ↔ Metasploitable 2 environment. It is not intended for production use without further hardening and testing.
