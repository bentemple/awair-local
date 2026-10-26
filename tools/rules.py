#!/usr/bin/env python3
"""Print Linux nftables rules for destination-preserving routing to this host.

Does not install rules. DNAT on a separate router needs reverse mode instead.
"""

import argparse
import ipaddress
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sensor", required=True, action="append", type=ipaddress.IPv4Address)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--port", default=8080, type=int)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", args.interface):
        parser.error("invalid interface name")
    if not 1 <= args.port <= 65535:
        parser.error("invalid port")
    sensors = ", ".join(map(str, args.sensor))
    print(f'''# Run on the proxy host only, after validating source routing and isolation.
# Validate: sudo nft -c -f generated.nft
# Apply: sudo nft -f generated.nft
# Undo: sudo nft delete table ip awair_capture
# Existing input firewall must separately allow these sources to TCP {args.port}.
table ip awair_capture {{
    set sensors {{ type ipv4_addr; elements = {{ {sensors} }}; }}
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "{args.interface}" ip saddr @sensors tcp dport {{ 80, 443, 8883 }} counter redirect to :{args.port}
    }}
    chain quarantine_forward {{
        type filter hook forward priority -10; policy accept;
        ip saddr @sensors counter drop
    }}
}}''')


if __name__ == "__main__":
    main()
