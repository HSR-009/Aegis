from time import sleep

from parser.suricata_log_reader import start_suricata_reader
from parser.suricata_parser import parse_suricata_line
from parser.event_store import save_event


def on_line(line):

    event = parse_suricata_line(line)

    if event:
        save_event(event)
        print(event)


observer = start_suricata_reader(
    "/var/log/suricata/fast.log",
    on_line
)

print("Watching Suricata...")

try:

    while True:
        sleep(1)

except KeyboardInterrupt:

    observer.stop()
    observer.join()
