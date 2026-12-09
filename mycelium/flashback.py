"""Flashback replay container parser.

Format (verified against Moulberry/Flashback ReplayWriter/ReplayReader):
  int32 BE magic (0xD780E884)
  varint actionCount
  actionCount x Identifier (utf8 string; 'ns:path' or two strings)
  int32 snapshotSize; snapshot bytes (skipped in MVP - initial world state)
  then entries until EOF: varint actionId, int32 size, payload bytes

A replay on disk is typically a directory: meta.json + c0.flashback, c1.flashback, ...
Each chunk file is an independent stream; ticks continue across chunks.
"""
import json
import struct
from pathlib import Path

MAGIC = 0xD780E884


def read_varint(buf, pos):
    result = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varint past end")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
        if shift > 35:
            raise ValueError("varint overflow")
    result &= 0xFFFFFFFF
    if result >= 0x80000000:
        result -= 0x100000000
    return result, pos


def read_varlong(buf, pos):
    result = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varlong past end")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
        if shift > 70:
            raise ValueError("varlong overflow")
    result &= (1 << 64) - 1
    if result >= 1 << 63:
        result -= 1 << 64
    return result, pos


def read_utf(buf, pos):
    (length,) = struct.unpack_from(">H", buf, pos)
    pos += 2
    return buf[pos:pos + length].decode("utf-8", "replace"), pos + length


def read_identifier(buf, pos):
    """Identifier is written as one 'ns:path' string, or (newer MC) two strings."""
    first, pos = read_utf(buf, pos)
    if ":" in first:
        return first, pos
    second, pos = read_utf(buf, pos)
    return f"{first}:{second}", pos


def read_identifier_u8(buf, pos):
    """Flashback >= 0.39 identifier: u8 length + raw 'ns:path' bytes."""
    (length,) = struct.unpack_from(">B", buf, pos)
    pos += 1
    return buf[pos:pos + length].decode("utf-8", "replace"), pos + length


def _scan_entries(data, pos, count):
    """Structural validation: walk entries (varint action id, int32 BE size,
    payload) and require the walk to end exactly at EOF, with every action id
    in range. Used to pick the right identifier encoding for the header."""
    p = pos
    n = len(data)
    while p < n:
        try:
            aid, p = read_varint(data, p)
        except ValueError:
            return False
        if aid < 0 or aid >= count:
            return False
        if p + 4 > n:
            return False
        (size,) = struct.unpack_from(">i", data, p)
        p += 4
        if size < 0 or p + size > n:
            return False
        p += size
    return p == n


def parse_header(data):
    """Parse the chunk-file header, auto-detecting the identifier encoding.

    Flashback <= 0.38 wrote identifiers as u16-BE-length strings (single
    'ns:path' or two namespace/path strings); Flashback >= 0.39 writes them
    as u8 length + raw bytes. Try both; keep the one whose post-snapshot
    entry walk lands exactly on EOF with all action ids in range.

    Returns (actions: {id: name}, actions_start: int)."""
    pos = 0
    (magic,) = struct.unpack_from(">I", data, pos)
    pos += 4
    if magic != MAGIC:
        raise ValueError(f"bad magic {magic:#x}")
    for reader in (read_identifier_u8, read_identifier):
        try:
            p = pos
            count, p = read_varint(data, p)
            if count < 0 or count > 64:
                continue
            actions = {}
            for i in range(count):
                name, p = reader(data, p)
                actions[i] = name
            if p + 4 > len(data):
                continue
            (snap_size,) = struct.unpack_from(">i", data, p)
            p += 4
            if snap_size < 0 or snap_size > 64 * 1024 * 1024:
                continue
            p += snap_size
            if _scan_entries(data, p, count):
                return actions, p
        except (ValueError, struct.error):
            continue
    raise ValueError("unrecognized container format: no identifier encoding "
                     "produced a valid entry walk")


def parse_chunk(data):
    """Yield events: ('tick',) or ('packet', payload) or ('other', action_name)."""
    actions, pos = parse_header(data)
    count = len(actions)
    # MVP: skip snapshot (initial world state). TODO: decode snapshot chunk
    # packets so components whose state never changes get a baseline value.
    while pos < len(data):
        aid, pos = read_varint(data, pos)
        (size,) = struct.unpack_from(">i", data, pos)
        pos += 4
        payload = data[pos:pos + size]
        pos += size
        name = actions.get(aid, f"?{aid}")
        path = name.split(":", 1)[-1]
        if path == "action/next_tick":
            yield ("tick",)
        elif path == "action/game_packet":
            yield ("packet", payload)
        else:
            yield ("other", name)


def load_replay(path):
    """Returns (metadata_or_None, total_ticks, events) where events are (tick, kind, data).

    Accepts an extracted replay directory, a single .flashback file, or a
    Flashback export zip (contains metadata.json + c*.flashback members)."""
    p = Path(path)
    meta = None
    if p.suffix.lower() == ".zip" or _is_zip(p):
        return _load_replay_zip(p)
    if p.is_dir():
        meta_path = p / "meta.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text())
        if meta and "chunks" in meta:
            chunk_names = list(meta["chunks"].keys())
        else:
            chunk_names = [f.name for f in p.glob("c*.flashback")]
        chunk_names.sort(key=lambda n: int("".join(filter(str.isdigit, n)) or 0))
        files = [p / n for n in chunk_names]
    elif p.is_file():
        files = [p]
    else:
        raise FileNotFoundError(p)

    tick = 0
    events = []
    for f in files:
        for kind, *rest in parse_chunk(f.read_bytes()):
            if kind == "tick":
                tick += 1
                continue
            events.append((tick, kind, rest[0] if rest else None))
    return meta, tick, events


def _is_zip(p):
    try:
        with open(p, "rb") as fh:
            return fh.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def _chunk_name(name):
    base = name.rsplit("/", 1)[-1]
    return base.startswith("c") and base.endswith(".flashback")


def _load_replay_zip(p):
    """Load a Flashback export zip: metadata.json (or meta.json) + c*.flashback."""
    import zipfile

    with zipfile.ZipFile(p) as z:
        names = z.namelist()
        meta = None
        for meta_name in ("metadata.json", "meta.json"):
            if meta_name in names:
                meta = json.loads(z.read(meta_name))
                break
        chunk_names = [n for n in names if _chunk_name(n)]
        if meta and isinstance(meta.get("chunks"), dict):
            listed = [n for n in meta["chunks"] if _chunk_name(n)]
            if listed:
                chunk_names = listed
        chunk_names.sort(key=lambda n: int("".join(filter(str.isdigit, n)) or 0))
        tick = 0
        events = []
        for name in chunk_names:
            for kind, *rest in parse_chunk(z.read(name)):
                if kind == "tick":
                    tick += 1
                    continue
                events.append((tick, kind, rest[0] if rest else None))
        return meta, tick, events
