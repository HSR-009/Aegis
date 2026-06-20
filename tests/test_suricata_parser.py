from parser.suricata_parser import parse_suricata_line

sample = (
    "06/19/2026-13:12:50.809837 "
    "[**] [1:2024364:5] "
    "ET SCAN Possible Nmap User-Agent Observed "
    "[**] [Classification: Web Application Attack] "
    "[Priority: 1] {TCP} "
    "192.168.56.104:55766 -> 192.168.56.105:80"
)

event = parse_suricata_line(sample)

print(event)
