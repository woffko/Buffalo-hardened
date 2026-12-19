#!/usr/bin/env python3
"""Prints the settings stored in a BS-MP20 configuration backup (config.bin).

The backup is text: one `name=%HEX` line per setting. The layouts below were
read from the save/load routines of firmware 2.0.6.8 (table at 0xf011c78c).
The stored password is never printed.

  cfgdump.py CONFIG.bin
"""
import struct
import sys

PORTS = 8
MODES = {1: "auto", 5: "100M full", 8: "auto, up to 5G", 9: "auto, up to 2.5G"}
TRUST = {0: "none", 1: "DSCP", 2: "802.1p", 3: "IP precedence"}


def port_list(mask):
    ports = [str(n + 1) for n in range(32) if mask >> n & 1]
    return ",".join(ports) if ports else "-"


def text(raw):
    return raw.split(b"\0", 1)[0].decode("latin-1")


def load(path):
    settings = {}
    with open(path, "rb") as f:
        for line in f.read().split(b"\n"):
            name, sep, value = line.strip().partition(b"=")
            if not sep:
                continue
            if value.startswith(b"%"):
                settings[name.decode()] = bytes.fromhex(value[1:].decode())
            else:
                settings[name.decode()] = value.decode("latin-1")
    return settings


def show_vlans(raw):
    kind, _flag, count = struct.unpack_from("<BBH", raw, 0)
    print("vlan mode: %s, %d VLANs" % ({1: "port based", 2: "802.1Q"}.get(kind, kind), count))
    if kind != 2:
        return
    mgmt_mode, mgmt_ports = struct.unpack_from("<BI", raw, 4)
    print("  management VLAN mode %d, ports %s" % (mgmt_mode, port_list(mgmt_ports)))
    at = 9
    for _ in range(count):
        vid, members, tagged = struct.unpack_from("<HII", raw, at)
        name = text(raw[at + 10:at + 27])
        mgmt = raw[at + 27]
        print("  VLAN %d %r: untagged %s, tagged %s%s" % (
            vid, name, port_list(members & ~tagged), port_list(tagged),
            ", management" if mgmt == 1 else ""))
        at += 28


def show_ports(s):
    desc, mode, enable = s["portdesc"], s["portmod"], s["portenable"]
    pvid = s["pvid"]
    jumbo, eee, apd = (struct.unpack("<I", s[k])[0] for k in ("jumbo", "eee", "apd"))
    prio = s["qosmapping"][:PORTS]
    for n in range(PORTS):
        speed, flow = struct.unpack_from("<HB", mode, n * 3)
        vid, tag_only, ingress, protected = struct.unpack_from("<HBBB", pvid, n * 5)
        flags = [
            "enabled" if struct.unpack_from("<H", enable, n * 2)[0] else "DISABLED",
            MODES.get(speed, "mode %d" % speed),
            "flow control" if flow else "no flow control",
            "jumbo" if jumbo >> n & 1 else "no jumbo",
            "EEE" if eee >> n & 1 else "no EEE",
            "pvid %d" % vid,
            "tagged only" if tag_only else "all frames",
            "ingress filter" if ingress else "no ingress filter",
            "priority %d" % prio[n],
        ]
        if apd >> n & 1:
            flags.append("auto power down")
        if protected == 1:
            flags.append("protected")
        print("  port %d %-12r %s" % (n + 1, text(desc[n * 15:n * 15 + 15]), ", ".join(flags)))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    s = load(sys.argv[1])
    print("firmware:", s.get("firmware_version"))
    show_vlans(s["vlanconf"])
    print("ports:")
    show_ports(s)

    lag = s["lagcfg"]
    groups = [(n + 1, struct.unpack_from("<I", lag, 2 + n * 20)[0]) for n in range(8) if lag[1 + n * 20]]
    print("LAG groups:", ", ".join("%d: ports %s" % (n, port_list(m)) for n, m in groups) or "none")

    mirror = s["mirrorctrl"]
    print("mirror sessions on:", [n for n in range(2) if mirror[n * 11]] or "none")

    snoop, filt, host_age, router_age = struct.unpack("<BBHH", s["igmpcfg"])
    print("IGMP snooping: %s, unknown multicast %s, host age %d s, router age %d s" % (
        "on" if snoop else "off", "filtered" if filt else "flooded", host_age, router_age))
    print("IGMP querier:", "on" if s["igmpquerier"][0] else "off")

    loop_on, action, seconds = struct.unpack("<BBI", s["loopprevention"])
    print("loop prevention: %s, action %d, %d s" % ("on" if loop_on else "off", action, seconds))

    qos_on, method, trust, qos_ports = struct.unpack("<BBBI", s["qoscfg"])
    print("QoS: %s, trust %s, %s, ports %s" % (
        "on" if qos_on else "off", TRUST.get(trust, trust),
        "WRR" if method == 2 else "strict", port_list(qos_ports)))
    table = s["qosmapping"]
    print("  DSCP map non-zero entries:", {n: v for n, v in enumerate(table[8:72]) if v} or "none")
    print("  802.1p map:", list(table[72:80]))
    voice = s["voice"]
    print("VoIP auto priority: %s, CoS %d" % ("on" if voice[0] == 1 else "off", voice[1]))

    print("rate limits set:", any(s["ratectrl"]), " storm control set:", any(s["stormctrl"]))
    print("static MAC filter entries:", sum(1 for n in range(1, len(s["staticmacfilter"]) - 5, 6)
                                            if any(s["staticmacfilter"][n:n + 6])))
    print("access control:", "on" if s["accesscontrol"][0] else "off")
    eth = s["ethconfig"]
    print("address mode byte %d, %s / %s, gateway %s" % (
        eth[0], ".".join(map(str, eth[1:5])), ".".join(map(str, eth[5:9])), ".".join(map(str, eth[9:13]))))


if __name__ == "__main__":
    main()
