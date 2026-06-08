#!/usr/bin/env python3
"""Scan for publicly exposed Bittensor nodes via Shodan + RPC check."""

import os
import sys
import textwrap

import requests
import shodan
from dotenv import load_dotenv

load_dotenv()

SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")
if not SHODAN_API_KEY:
    sys.exit("Missing SHODAN_API_KEY in environment / .env")

TIMEOUT = 5
RPC_PAYLOAD = {"method": "system_peers", "params": [], "id": 1, "jsonrpc": "2.0"}


def shodan_search():
    api = shodan.Shodan(SHODAN_API_KEY)
    results = []
    try:
        for match in api.search_cursor('port:9944 "subtensor"'):
            ip = match.get("ip_str", "")
            org = match.get("org", "—")
            country = match.get("location", {}).get("country_name", "—")
            # grab first 120 chars of banner for context
            banner = (match.get("data") or "").replace("\n", " ").strip()
            banner = textwrap.shorten(banner, width=120)
            results.append({"ip": ip, "org": org, "country": country, "banner": banner})
    except shodan.APIError as e:
        sys.exit(f"Shodan error: {e}")
    return results


def check_rpc(ip):
    url = f"http://{ip}:9944"
    try:
        resp = requests.post(url, json=RPC_PAYLOAD, timeout=TIMEOUT)
        data = resp.json()
        peers = data.get("result")
        peer_count = len(peers) if isinstance(peers, list) else "?"
        return True, peer_count
    except Exception:
        return False, 0


def main():
    print("Querying Shodan for port:9944 \"subtensor\" …\n")
    nodes = shodan_search()
    print(f"Found {len(nodes)} result(s) on Shodan.\n")

    header = f"{'IP':<18} {'Org':<35} {'RPC open':<10} {'Peers':<8} {'Country':<20} Banner"
    print(header)
    print("─" * len(header))

    for node in nodes:
        ip = node["ip"]
        rpc_open, peer_count = check_rpc(ip)
        flag = "ja" if rpc_open else "nein"
        peers_str = str(peer_count) if rpc_open else "—"
        print(
            f"{ip:<18} {node['org'][:34]:<35} {flag:<10} {peers_str:<8} "
            f"{node['country'][:19]:<20} {node['banner'][:80]}"
        )


if __name__ == "__main__":
    main()
