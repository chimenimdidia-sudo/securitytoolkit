import ipaddress
import socket
import subprocess

from modules.db import add_alert, add_block, is_blocked, get_expired_blocks, deactivate_block

BLOCKABLE_NETWORKS = ["192.168.56.0/24"]
NEVER_BLOCK = {"127.0.0.1", "192.168.56.1"}
BLOCK_MINUTES = 10


def own_addresses():
    found = set(NEVER_BLOCK)
    try:
        found.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return found


def can_block(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.version != 4:
        return False
    if address.is_loopback or address.is_multicast or address.is_unspecified:
        return False
    if str(address) in own_addresses():
        return False
    return any(address in ipaddress.ip_network(n) for n in BLOCKABLE_NETWORKS)


def rule_name(ip):
    return "SecurityToolkit-Block-" + ip


def run_netsh(args):
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall"] + args,
            capture_output=True, text=True, timeout=15,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def block_ip(ip, reason, minutes=BLOCK_MINUTES):
    if not can_block(ip):
        return False
    ip = str(ipaddress.ip_address(ip))
    if is_blocked(ip):
        return False
    inbound = run_netsh(["add", "rule", "name=" + rule_name(ip), "dir=in",
                         "action=block", "remoteip=" + ip, "enable=yes"])
    if inbound:
        run_netsh(["add", "rule", "name=" + rule_name(ip), "dir=out",
                   "action=block", "remoteip=" + ip, "enable=yes"])
        add_block(ip, reason, minutes)
        add_alert("Firewall", "high",
                  "Blocked " + ip + " for " + str(minutes) + " minutes (" + reason + ")")
    else:
        add_alert("Firewall", "medium",
                  "Could not block " + ip + " (run as administrator)")
    return inbound


def unblock_ip(ip):
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return False
    ok = run_netsh(["delete", "rule", "name=" + rule_name(ip)])
    if ok:
        deactivate_block(ip)
    return ok


def expire_blocks():
    for ip in get_expired_blocks():
        unblock_ip(ip)