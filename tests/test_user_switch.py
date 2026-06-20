from parser.auth_parser import parse_auth_line

sample = (
    "Jun 19 10:00:00 metasploitable "
    "su[1234]: Successful su for root by msfadmin"
)

event = parse_auth_line(sample)

print(event)
