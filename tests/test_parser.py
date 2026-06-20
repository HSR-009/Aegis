from parser.auth_parser import parse_auth_line


test_lines = [

    "Jun  5 05:40:46 metasploitable sshd[4872]: Accepted password for msfadmin from 192.168.56.104 port 47726 ssh2",

    "Jun  5 05:39:03 metasploitable sshd[4856]: Failed password for root from 192.168.56.104 port 48954 ssh2",

    "Jun  5 05:41:00 metasploitable sudo: msfadmin : TTY=pts/1 ; PWD=/home/msfadmin ; USER=root ; COMMAND=/usr/bin/tail -50 /var/log/auth.log"
]


for line in test_lines:

    event = parse_auth_line(line)

    print(event)
