from parser.suricata_parser import parse_suricata_line

line = (
    "06/20/2026-11:47:26.002977 "
    "[**] [1:2260002:1] "
    "SURICATA Applayer Detect protocol only one direction "
    "[**] [Classification: Generic Protocol Command Decode] "
    "[Priority: 3] {TCP} "
    "192.168.56.104:51958 -> 192.168.56.105:80"
)

print(parse_suricata_line(line))
