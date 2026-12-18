"""Minecraft clientbound block-change packet decoding.

Two protocol generations are supported:
  * 1.20.4 (MCHPRS_IO, protocol 765): section header = FIXED 8-byte
    big-endian packed section pos (same 22/22/20-bit packing as 1.21.x),
    entries = VarLong (state<<12 | x<<8 | z<<4 | y) -- verified against the
    MCHPRS_IO source (CUpdateSectionBlocks) AND a real Replay Mod capture of
    that server (lever/torch/wire updates at the AND-gate positions decode
    exactly, end-of-payload exact). Block packet ids on 765: block_update
    0x09, block_entity_data 0x07, section_blocks_update 0x47 -- resolved
    from the blockdata table, never hardcoded (see block_packet_ids).
  * 1.21.x (MCHPRS 1.21.8, protocol 772): same fixed-long section header
    (MCHPRS writes write_long; vanilla 1.21.8 client recordings agree),
    ids 0x06/0x08/0x4d.
    The older 1.19.3-1.20.1 layout (3x VarInt section coords + shift32
    entries, per MC-258163) remains decodable via --section-layout shift32.
    Block-position packing (block_update / block_entity_data) is unchanged
    between the two: (x & 0x3FFFFFF)<<38 | (z & 0x3FFFFFF)<<12 | (y & 0xFFF).

Packet frames stored by Flashback may or may not include the leading packet-id
varint depending on the MC version that recorded them; --packet-ids handles it
(default 'auto' tries id-first, then body-only).

1.20.4 section entry packing differs across MC versions:
  shift32 (1.19.3-1.20.x, per MC-258163): entry = state<<32 | idx, idx = x | z<<4 | y<<8
  shift12 (mcprotocollib current):        entry = state<<12 | p,  p  = x<<8 | z<<4 | y
The 1.21.8 layout ("v1218") uses shift12 entry packing with the packed
chunk-pos header above. --section-layout auto picks by the table's protocol
(>= 772 -> v1218 first, else shift32/shift12), with sanity checks.
"""
from .flashback import read_varint, read_varlong

# Block packet ids move between protocol generations (1.20.4/765 uses
# 0x07/0x09/0x47; 1.21.8/772 uses 6/8/0x4d), so they are resolved per-table
# by NAME via block_packet_ids(). The constants below are the 1.21.x values,
# used only as a fallback for tables that lack the names.
PACKET_BLOCK_ENTITY_DATA = 6
PACKET_BLOCK_UPDATE = 8
PACKET_SECTION_BLOCKS_UPDATE = 77

_BLOCK_ID_ALIASES = {
    "block_update": ("block_update", "update_block"),
    "section_blocks_update": ("section_blocks_update", "update_section_blocks"),
    "block_entity_data": ("block_entity_data",),
}


def block_packet_ids(table):
    """(block_update, section_blocks_update, block_entity_data) wire ids for
    this table's protocol, resolved by name from the table's packet_ids;
    falls back to the 1.21.x constants when a name is missing."""
    by_name = {}
    for name, pid in (table.get("packet_ids") or {}).items():
        by_name.setdefault(name.rsplit(":", 1)[-1], pid)

    def lookup(kind, default):
        for alias in _BLOCK_ID_ALIASES[kind]:
            if alias in by_name:
                return by_name[alias]
        return default

    return (lookup("block_update", PACKET_BLOCK_UPDATE),
            lookup("section_blocks_update", PACKET_SECTION_BLOCKS_UPDATE),
            lookup("block_entity_data", PACKET_BLOCK_ENTITY_DATA))


def unpack_pos_packed64(v):
    """Packed BlockPos (1.20.2+): (x&0x3FFFFFF)<<38 | (z&0x3FFFFFF)<<12 | (y&0xFFF)."""
    x = (v >> 38) & 0x3FFFFFF
    z = (v >> 12) & 0x3FFFFFF
    y = v & 0xFFF
    if x >= 1 << 25:
        x -= 1 << 26
    if z >= 1 << 25:
        z -= 1 << 26
    if y >= 1 << 11:
        y -= 1 << 12
    return x, y, z


def _decode_section_v1204(payload, max_state, layout):
    """Header: VarInt sx, VarInt sy, VarInt sz (absolute section coords), VarInt n,
    then n x VarLong packed entries."""
    pos = 0
    sx, pos = read_varint(payload, pos)
    sy, pos = read_varint(payload, pos)
    sz, pos = read_varint(payload, pos)
    n, pos = read_varint(payload, pos)
    if n < 0 or n > 4096:
        raise ValueError("bad section change count")
    entries = []
    for _ in range(n):
        v, pos = read_varlong(payload, pos)
        if layout == "shift32":
            state, idx = v >> 32, v & 0xFFF
            lx, lz, ly = idx & 0xF, (idx >> 4) & 0xF, (idx >> 8) & 0xF
        else:
            state, idx = v >> 12, v & 0xFFF
            lx, lz, ly = (idx >> 8) & 0xF, (idx >> 4) & 0xF, idx & 0xF
        if idx > 0xFFF or not (0 <= state <= max_state):
            raise ValueError(f"entry out of range (state={state}, idx={idx})")
        entries.append(((sx * 16 + lx, sy * 16 + ly, sz * 16 + lz), state))
    if pos != len(payload):
        raise ValueError(f"trailing bytes: {pos} != {len(payload)}")
    return entries


def _unpack_packed_section_pos(v):
    """cx: 22 bits << 42, cz: 22 bits << 20, cy: 20 bits (22+22+20 = 64),
    chunk-index units, cx/cz/cy sign-extended."""
    cx = (v >> 42) & 0x3FFFFF
    cz = (v >> 20) & 0x3FFFFF
    cy = v & 0xFFFFF
    if cx >= 1 << 21:
        cx -= 1 << 22
    if cz >= 1 << 21:
        cz -= 1 << 22
    if cy >= 1 << 19:
        cy -= 1 << 20
    return cx, cy, cz


def _decode_section_v1218(payload, max_state, fixed_pos=False):
    """1.21.x section_blocks_update (MCHPRS CUpdateSectionBlocks):
    section pos (cx 22b <<42 | cz 22b <<20 | cy 20b, chunk-index units),
    VarInt n, then n x VarLong (state<<12 | x<<8 | z<<4 | y).

    The pos is written with write_long -- FIXED 8-byte BE -- in MCHPRS and in
    vanilla 1.21.8 client recordings (verified against a real Flashback 0.39.10
    replay). fixed_pos=False parses it as a VarLong instead (tolerant fallback)."""
    if fixed_pos:
        if len(payload) < 8:
            raise ValueError("short section pos")
        v = int.from_bytes(payload[:8], "big", signed=True)
        pos = 8
    else:
        v, pos = read_varlong(payload, 0)
    cx, cy, cz = _unpack_packed_section_pos(v)
    n, pos = read_varint(payload, pos)
    if n < 0 or n > 4096:
        raise ValueError("bad section change count")
    entries = []
    for _ in range(n):
        e, pos = read_varlong(payload, pos)
        state, idx = e >> 12, e & 0xFFF
        lx, lz, ly = (idx >> 8) & 0xF, (idx >> 4) & 0xF, idx & 0xF
        if not (0 <= state <= max_state):
            raise ValueError(f"entry out of range (state={state})")
        entries.append(((cx * 16 + lx, cy * 16 + ly, cz * 16 + lz), state))
    if pos != len(payload):
        raise ValueError(f"trailing bytes: {pos} != {len(payload)}")
    return entries


def _decode_section(payload, max_state, layout):
    if layout == "v1218":
        return _decode_section_v1218(payload, max_state)
    if layout == "v1218_fixpos":
        return _decode_section_v1218(payload, max_state, fixed_pos=True)
    return _decode_section_v1204(payload, max_state, layout)


def decode_packet(payload, table, packet_ids_included="auto", section_layout="auto"):
    """Returns list of changes: (pos, state_id) or ('BE_DATA', pos). Raises ValueError."""
    states = table.get("block_states", {})
    known_ids = set(table.get("packet_ids", {}).values())
    protocol = table.get("protocol") or 0
    try:
        max_state = max(int(k) for k in states)
    except ValueError:
        max_state = 1 << 20

    block_update_id, section_id, be_data_id = block_packet_ids(table)
    candidates = []
    if packet_ids_included in ("auto", "yes"):
        candidates.append(True)
    if packet_ids_included in ("auto", "no"):
        # Only try the body-only interpretation if the leading varint is NOT a
        # known packet id: if it is, the frame is id-first and a body-only
        # re-read would silently misdecode (e.g. a section packet read as a
        # block_update, yielding garbage coordinates).
        try:
            first_pid, _ = read_varint(payload, 0)
        except ValueError:
            first_pid = None
        if first_pid not in known_ids:
            candidates.append(False)

    errors = []
    for with_id in candidates:
        try:
            pos = 0
            pid, pos = (read_varint(payload, pos) if with_id else (None, 0))
            if with_id and pid not in known_ids and pid not in (
                block_update_id, section_id, be_data_id
            ):
                raise ValueError(f"unknown packet id {pid}")
            if pid == block_update_id or (pid is None and not with_id):
                if len(payload) < pos + 8:
                    raise ValueError("short block_update payload")
                v = int.from_bytes(payload[pos:pos + 8], "big", signed=True)
                x, y, z = unpack_pos_packed64(v)
                state, _ = read_varint(payload, pos + 8)
                return [((x, y, z), state)]
            if pid == section_id:
                if section_layout == "auto":
                    # 1.20.4 (765) uses the fixed-long header too (verified
                    # against MCHPRS_IO source + a real capture), so fixpos
                    # goes first there as well; shift32/shift12 remain for
                    # older 1.19.3-1.20.1 tables/recordings.
                    layouts = (["v1218_fixpos", "v1218", "shift12"] if protocol >= 772
                               else ["v1218_fixpos", "shift32", "shift12", "v1218"])
                else:
                    layouts = [section_layout]
                last = None
                for layout in layouts:
                    try:
                        return _decode_section(payload[pos:], max_state, layout)
                    except ValueError as e:
                        last = e
                raise last
            if pid == be_data_id:
                if len(payload) < pos + 8:
                    raise ValueError("short block_entity_data payload")
                v = int.from_bytes(payload[pos:pos + 8], "big", signed=True)
                x, y, z = unpack_pos_packed64(v)
                return [("BE_DATA", (x, y, z))]  # MVP: position only, NBT skipped
            raise ValueError(f"unhandled packet id {pid}")
        except ValueError as e:
            errors.append(str(e))
    raise ValueError("; ".join(errors))
