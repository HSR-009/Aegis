# Aegis v1.1 Synthetic Offline Demonstration Fixtures

All records in this directory are **synthetic** and created solely for
reproducible offline demonstration and automated testing.

- IP addresses use reserved RFC 5737 documentation ranges only:
  `192.0.2.0/24`, `198.51.100.0/24`, and `203.0.113.0/24`.
- Hostnames (`web-app-01`, `bastion-02`, `db-03`) and accounts (`student`,
  `operator`, `svc_backup`, `charlie`, `alice`, `bob`, `dana`, `eve`, `frank`)
  are fictional.
- `fast.log` uses Suricata **`fast.log`** format (not EVE JSON).
- No real credentials, laboratory captures, or private data are included.
- `expected_results.json` documents the expected correlation outcomes used by
  automated tests to validate the real engine output.
