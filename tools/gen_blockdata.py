"""Generate Mycelium's block-state/packet table from an MCHPRS checkout.

Reads mc_data/blocks.json (block states with network ids) and, for the play
packet ids, either mc_data/packets.json (newer checkouts) or -- for checkouts
that predate packets.json, the struct literals in
crates/network/src/packets/clientbound.rs. The target version is auto-detected
from crates/world/src/lib.rs (MC_VERSION / PROTOCOL_VERSION constants).

Usage: python tools/gen_blockdata.py /path/to/MCHPRS [out.json]
       default out: mycelium/data/blocks_<version>.json (e.g. blocks_1_21_8.json)
"""
import json
import re
import sys
from pathlib import Path

# MCHPRS struct -> the packet name the pipeline looks up by (matching the
# naming in mc_data/packets.json). Everything else gets a mechanical
# snake_case name from the struct.
_CANONICAL_PACKET_NAMES = {
    "CUpdateSectionBlocks": "minecraft:section_blocks_update",
    "UpdateTime": "minecraft:set_time",
}

_PLAY_MARKER = "// Play Packets"


def _snake(struct_name):
    bare = re.sub(r"^C(?=[A-Z])", "", struct_name)
    return "minecraft:" + re.sub(r"(?<!^)(?=[A-Z])", "_", bare).lower()


def extract_play_packet_ids(mchprs_path):
    """Play-state clientbound packet ids for MCHPRS checkouts without
    mc_data/packets.json: parsed from the PacketEncoder::new literals in the
    '// Play Packets' section of clientbound.rs.

    Verified for MCHPRS_IO (1.20.4 / protocol 765) against a real Replay Mod
    capture of that server: CBlockUpdate=0x09 and CUpdateSectionBlocks=0x47
    decode the AND-gate lever/torch flips exactly (positions and block-state
    ids match mc_data/blocks.json). Packets MCHPRS does not implement (e.g.
    vanilla-only update_attributes) are absent -- harmless for live capture
    (only block packets are decoded) but a 1.20.4 Flashback report could hit
    decode_packet's body-only fallback on them."""
    src = (Path(mchprs_path) / "crates" / "network" / "src" / "packets"
           / "clientbound.rs").read_text()
    i = src.find(_PLAY_MARKER)
    if i < 0:
        raise SystemExit(
            f"could not find the '{_PLAY_MARKER}' section in clientbound.rs "
            "-- is this an MCHPRS checkout?")
    ids = {}
    pat = (r"impl ClientBoundPacket for (\w+)\s*\{.*?"
           r"PacketEncoder::new\(\s*\w+,\s*(0x[0-9A-Fa-f]+)\s*\)")
    for m in re.finditer(pat, src[i:], re.S):
        struct_name, pid = m.group(1), int(m.group(2), 16)
        name = _CANONICAL_PACKET_NAMES.get(struct_name) or _snake(struct_name)
        if pid in ids:
            raise SystemExit(
                f"packet id {pid:#x} claimed by both {ids[pid]} and "
                f"{struct_name} -- clientbound.rs layout changed?")
        ids[pid] = name
    if not ids:
        raise SystemExit("no play packet ids found in clientbound.rs")
    return {name: pid for pid, name in ids.items()}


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

    packets_path = m / "mc_data" / "packets.json"
    if packets_path.exists():
        packets = json.loads(packets_path.read_text())
        packet_ids = {
            name: meta["protocol_id"]
            for name, meta in packets["play"]["clientbound"].items()
            if isinstance(meta, dict) and "protocol_id" in meta
        }
    else:
        packet_ids = extract_play_packet_ids(m)
        print(f"note: no mc_data/packets.json -- play packet ids extracted "
              f"from clientbound.rs ({len(packet_ids)} packets)",
              file=sys.stderr)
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
