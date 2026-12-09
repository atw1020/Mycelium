import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.protocol import decode_packet, unpack_pos_packed64

TABLE = {
    "block_states": {
        "5916": {"name": "minecraft:redstone_torch", "props": {"lit": "true"}},
    },
    "packet_ids": {"minecraft:block_update": 8},
}


def pack_pos(x, y, z):
    v = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    v &= (1 << 64) - 1
    if v >= 1 << 63:
        v -= 1 << 64
    return v


def write_varint(v):
    out = bytearray()
    u = v & 0xFFFFFFFF
    while True:
        b = u & 0x7F
        u >>= 7
        out.append(b | (0x80 if u else 0))
        if not u:
            return bytes(out)


def write_varlong(v):
    out = bytearray()
    u = v & ((1 << 64) - 1)
    while True:
        b = u & 0x7F
        u >>= 7
        out.append(b | (0x80 if u else 0))
        if not u:
            return bytes(out)


def test_roundtrip_block_update():
    body = pack_pos(116, 8, 111).to_bytes(8, "big", signed=True) + write_varint(5916)
    frame = write_varint(8) + body  # id-included
    changes = decode_packet(frame, TABLE)
    assert changes == [((116, 8, 111), 5916)]
    changes2 = decode_packet(body, TABLE, packet_ids_included="no")
    assert changes2 == changes


def test_negative_coords():
    assert unpack_pos_packed64(pack_pos(-100, -50, -200)) == (-100, -50, -200)
    body = pack_pos(-100, -50, -200).to_bytes(8, "big", signed=True) + write_varint(5916)
    assert decode_packet(write_varint(8) + body, TABLE) == [((-100, -50, -200), 5916)]


def test_section_update_shift32():
    # section (7, 0, 6); one change at local (x=4, y=8, z=11), state 5916
    sx, sy, sz = 7, 0, 6
    idx = 4 | (11 << 4) | (8 << 8)  # x | z<<4 | y<<8  (1.19.3-1.20.x convention)
    body = (
        write_varint(sx) + write_varint(sy) + write_varint(sz) + write_varint(1)
        + write_varlong((5916 << 32) | idx)
    )
    changes = decode_packet(write_varint(77) + body, TABLE, section_layout="shift32")
    assert changes == [((7 * 16 + 4, 0 * 16 + 8, 6 * 16 + 11), 5916)]


TABLE_1218 = dict(TABLE, protocol=772)


def test_section_update_v1218():
    # 1.21.8 layout (MCHPRS CUpdateSectionBlocks + vanilla client recordings):
    # FIXED 8-byte BE packed chunk pos + VarInt count +
    # VarLong (state<<12 | x<<8 | z<<4 | y) entries.
    # section (7, 20, -1); change at local (x=4, y=8, z=11), state 5916
    cx, cy, cz = 7, 20, -1
    pos = ((cx & 0x3FFFFF) << 42) | ((cz & 0x3FFFFF) << 20) | (cy & 0xFFFFF)
    idx = (4 << 8) | (11 << 4) | 8  # x<<8 | z<<4 | y
    body = pos.to_bytes(8, "big", signed=True) + write_varint(1) + write_varlong((5916 << 12) | idx)
    expected = [((7 * 16 + 4, 20 * 16 + 8, -1 * 16 + 11), 5916)]
    # auto layout on a 1.21.8 table picks v1218 (fixed pos first)
    changes = decode_packet(write_varint(77) + body, TABLE_1218)
    assert changes == expected, changes
    # explicit varlong-pos override still works (tolerant fallback)
    body_vl = write_varlong(pos) + write_varint(1) + write_varlong((5916 << 12) | idx)
    assert decode_packet(write_varint(77) + body_vl, TABLE_1218,
                         section_layout="v1218") == expected
    # NOTE: auto layout selection is driven by the table's protocol field;
    # a mismatched table may decode garbage rather than raising, so we don't
    # assert rejection here -- always use the table matching the server MC
    # version.


def test_section_update_v1218_negative_chunk():
    # negative chunk coords round-trip through the sign-extended fields
    cx, cy, cz = -3, 4, -100
    pos = ((cx & 0x3FFFFF) << 42) | ((cz & 0x3FFFFF) << 20) | (cy & 0xFFFFF)
    idx = (15 << 8) | (0 << 4) | 3  # x=15, z=0, y=3
    pos_signed = pos - (1 << 64) if pos >= (1 << 63) else pos
    body = pos_signed.to_bytes(8, "big", signed=True) + write_varint(1) + write_varlong((5916 << 12) | idx)
    expected = [((-3 * 16 + 15, 4 * 16 + 3, -100 * 16 + 0), 5916)]
    assert decode_packet(write_varint(77) + body, TABLE_1218) == expected


def test_known_packet_id_not_misread_as_body():
    # A frame whose leading varint is a known packet id must not fall through
    # to the body-only interpretation (which once misdecoded a section packet
    # as a block_update and produced garbage coordinates).
    cx, cy, cz = 0, -4, -1
    pos = ((cx & 0x3FFFFF) << 42) | ((cz & 0x3FFFFF) << 20) | (cy & 0xFFFFF)
    idx = (4 << 8) | (2 << 4) | 4  # x=4, z=2, y=4
    body = pos.to_bytes(8, "big", signed=True) + write_varint(1) + write_varlong((5804 << 12) | idx)
    frame = write_varint(77) + body
    changes = decode_packet(frame, TABLE_1218)
    assert changes == [((4, -4 * 16 + 4, -16 + 2), 5804)], changes


if __name__ == "__main__":
    for fn in list(globals().values()):
        if callable(fn) and getattr(fn, "__name__", "").startswith("test_"):
            fn()
            print(f"ok {fn.__name__}")
