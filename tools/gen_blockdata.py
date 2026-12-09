"""Generate Mycelium's block-state/packet table from an MCHPRS checkout.

Reads mc_data/blocks.json (block states with network ids) and
mc_data/packets.json (protocol ids), and auto-detects the target version from
crates/world/src/lib.rs (MC_VERSION / PROTOCOL_VERSION constants).

Usage: python tools/gen_blockdata.py /path/to/MCHPRS [out.json]
       default out: mycelium/data/blocks_<version>.json (e.g. blocks_1_21_8.json)
"""
import json
import re
import sys
from pathlib import Path


def detect_version(mchprs_path):
    """(mc_version, protocol) from MCHPRS source constants."""
    src = (Path(mchprs_path) / "crates" / "world" / "src" / "lib.rs").read_text()
    m = re.search(r'MC_VERSION:\s*&str\s*=\s*"([^"]+)"', src)
    p = re.search(r'PROTOCOL_VERSION:\s*i32\s*=\s*(\d+)', src)
    if not m or not p:
        raise SystemExit(
            "could not detect MC_VERSION/PROTOCOL_VERSION in "
            "crates/world/src/lib.rs -- is this an MCHPRS checkout?")
    return m.group(1), int(p.group(1))


def generate(mchprs_path, out_path=None):
    m = Path(mchprs_path)
    version, protocol = detect_version(m)
    blocks = json.loads((m / "mc_data" / "blocks.json").read_text())
    packets = json.loads((m / "mc_data" / "packets.json").read_text())

    packet_ids = {
        name: meta["protocol_id"]
        for name, meta in packets["play"]["clientbound"].items()
        if isinstance(meta, dict) and "protocol_id" in meta
    }
    block_states = {}
    for name, blk in blocks.items():
        for st in blk.get("states", []):
            block_states[str(st["id"])] = {"name": name, "props": st.get("properties", {})}

    if out_path is None:
        out_path = (Path(__file__).resolve().parent.parent / "mycelium" / "data"
                    / f"blocks_{version.replace('.', '_')}.json")
    out = {
        "version": version,
        "protocol": protocol,
        "packet_ids": packet_ids,
        "block_states": block_states,
    }
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(json.dumps(out))
    print(f"wrote {out_path}: MC {version} (protocol {protocol}), "
          f"{len(block_states)} block states, {len(packet_ids)} packets")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    generate(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
