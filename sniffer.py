import sys
import threading
import time
from scapy.all import sniff, IP, TCP, conf
from modules.ids import Detector
from modules.blocker import expire_blocks

detector = Detector(auto_block=True)


def is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def expiry_loop():
    while True:
        time.sleep(30)
        try:
            expire_blocks()
        except Exception:
            pass


def find_interface(arg):
    if arg.isdigit():
        try:
            return conf.ifaces.dev_from_index(int(arg))
        except ValueError:
            return None
    wanted = arg.lower()
    for iface in conf.ifaces.values():
        text = (str(iface.name) + " " + str(getattr(iface, "description", ""))).lower()
        if wanted in text:
            return iface
    return None


def process(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        flags = int(packet[TCP].flags)
        is_syn = (flags & 0x02) != 0 and (flags & 0x10) == 0
        detector.handle_packet(packet[IP].src, packet[TCP].dport, is_syn)


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "host-only"
    iface = find_interface(arg)
    if iface is None:
        print("Could not find a network adapter matching:", arg)
        print("Available adapters:")
        for i in conf.ifaces.values():
            print("  index", i.index, "-", i.name, "-", i.ip)
        sys.exit(1)
    print("IDS sniffer started on:", iface.name)
    if is_admin():
        print("Running as administrator: automatic blocking is ON.")
    else:
        print("WARNING: not administrator. Attacks will be detected but NOT blocked.")
    print("Press Ctrl+C to stop.")
    threading.Thread(target=expiry_loop, daemon=True).start()
    sniff(iface=iface, prn=process, store=False)