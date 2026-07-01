# Aegis — Architecture

## What Aegis Does Differently

Most security monitoring tools operate at the event level — they detect
individual suspicious actions and generate alerts. Aegis operates at the
incident level. It waits until a complete sequence of related events has
been observed, then reconstructs what happened as a single coherent story.

The distinction matters because individual events are almost always
ambiguous. A failed SSH login could be a typo. A port scan could be a
network admin. A sudo command could be routine maintenance. It is only
when these events are observed together, in sequence, from the same
source, within a meaningful time window, that they become evidence of
an attack. Aegis is designed to recognize that context rather than
generate noise from individual datapoints.

---

## Pipeline Overview

```text
Metasploitable auth.log                Suricata fast.log

        │                                      │
        ▼                                      ▼

remote_log_reader.py             suricata_log_reader.py
(SSH auth.log stream)            (watchdog local file)

        │                                      │
        ▼                                      ▼

  auth_parser.py                  suricata_parser.py

        │                                      │
        └──────────────────┬───────────────────┘
                           ▼

                  session_tracker.py
                  (IP enrichment)

                           │
                           ▼

                    event_store.py
                  data/events.json

                           │
                           ▼

             reconstruction_engine.py
             (generic chain matching)

                           │
                           ▼

                   incident_store.py
                data/incidents.json

                           │
                           ▼

                      narrator.py
               (Ollama + qwen2.5:1.5b)

                           │
                           ▼

                       app.py
                  (Flask REST API)

                           │
                           ▼

                  dashboard/index.html
                  (localhost:5000)
```

---

## Design Decisions

### Generic Chain Engine

Attack chains are defined as structured data in `engine/chain_rules.py`,
not as code. Each chain specifies:

- An ordered list of steps (event types + minimum counts)
- A linking field (`source_ip` or `user`)
- A time window in seconds

The `match_chain()` function in `reconstruction_engine.py` evaluates
any chain definition against the event stream without modification.
Adding a new attack pattern means adding a dictionary to `ATTACK_CHAINS`
— no new detection code is required.

This was a deliberate choice over writing per-pattern detection functions.
A hardcoded approach would have meant one function per chain, making the
engine harder to extend and the chain definitions invisible in the code.

### Session-Aware IP Enrichment

Auth.log does not include a source IP in `SUDO_EXECUTION` or
`USER_SWITCH` events. These events only record the username involved.

Without enrichment, source-IP-based chain linking would silently fail
for any chain that includes post-login activity — the events would have
no `source_ip` to link against.

`SessionTracker` solves this by tracking the source IP of the most
recent `SSH_SUCCESS_LOGIN` for each username, then propagating that IP
onto subsequent `SUDO_EXECUTION` and `USER_SWITCH` events from the same
user before they reach the event store.

### Remote Log Collection via SSH

Aegis runs on Kali Linux and monitors Metasploitable 2 remotely.

`remote_log_reader.py` establishes a persistent SSH connection to the
target machine and continuously streams `auth.log` using `tail -f`.
This allows Aegis to monitor authentication events in real time
without requiring any software to be installed on the monitored host.

Suricata runs locally on Kali and monitors the network interface
directly. Its `fast.log` is watched by `suricata_log_reader.py`
using the `watchdog` library.

### Local LLM Narration

The narrator uses Ollama with `qwen2.5:1.5b`, running entirely on the
local machine. This was chosen over cloud LLM APIs for three reasons
specific to a security tool:

1. No sensitive log data leaves the host
2. No API key or internet connection required
3. Zero ongoing cost

`llama3` was the original target model but requires approximately
4.5GB RAM, which exceeded the available Kali VM allocation.
`qwen2.5:1.5b` provides readable incident summaries while fitting
comfortably within the available memory constraints of the Kali VM.

Although larger models can generate richer narratives,
`qwen2.5:1.5b` offers a practical balance between speed,
resource usage, and output quality for this project.

The Ollama API interface is identical regardless of model—switching
to a larger model on higher-spec hardware requires changing one line
in `narrator/narrator.py`.

The narrator receives a structured incident object (not raw logs) and
is asked to produce a 3–4 sentence plain-English summary. Giving the
LLM structured input rather than raw log data reduces the risk of
hallucination and keeps the reconstruction engine—not the LLM—as
the authoritative source of what happened.

### Incremental Engine Processing

The reconstruction engine uses a high-water mark stored in
`data/last_processed.json` to avoid reprocessing historical incidents
on every cycle.

On each run, `run_engine()` loads all events (preserving full context
for chain matching across time window boundaries), reconstructs all
matching incidents, then filters to only those whose `end_time` is
newer than the last processed timestamp. The cursor advances only after
successful persistence—if Aegis exits mid-cycle, the cursor does not
move and the incidents will be redetected and saved on the next run.

---

## Known Limitations

**Rule-based detection only**

Aegis detects patterns it has been explicitly taught. Novel attack
techniques not covered by the five defined chains will not be detected.
This is an inherent limitation of rule-based correlation and would
require ML-based anomaly detection to address.

**any_order stage permissiveness**

The `any_order` group matcher satisfies a recon stage using events
found anywhere within the time window, rather than strictly before the
next ordered stage begins. In practice this does not affect correctness
for the current attack chains in a controlled lab environment, but
could produce false positives in noisier production environments.
Strict chronological stage boundary enforcement is a planned
enhancement.

**Unbounded event storage**

`events.json` grows indefinitely during long sessions. The engine
rescans this file on every cycle, so performance degrades as the file
grows. Log rotation or another persistent storage backend (such as
SQLite) would address this in larger deployments while preserving the
current lightweight JSON-based design.

**Single target architecture**

Aegis is designed to monitor one target host. Extending to multiple
targets would require the event schema to include a `monitored_host`
field and the chain engine to group events by host as well as
`source_ip` or `user`.

**Narrator timeout variance**

Narrative generation typically takes between 30 seconds and 2 minutes
depending on available system memory and concurrent process load. This
is a hardware constraint of running a 1.5B parameter model on a 2GB VM.

A timeout handler and loading indicator are planned dashboard
improvements.
