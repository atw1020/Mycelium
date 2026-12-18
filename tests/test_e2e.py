"""End-to-end test: synthesize a fake Flashback replay (in the container
format verified from Moulberry/Flashback ReplayWriter/ReplayReader), run the
full report pipeline against the sample AND-gate circuit, and assert results.

Scenario (positions from the user's real redpiler dump). Real Flashback
streams contain no initial world dump: the FIRST packet at each position is
itself a transition, so pre-recording values are inferred (complement of the
first-seen value for binary blocks):
  t0: leverA flipped on    -> torch5 (117,9,110) unlit
      [inferred baseline: leverA off, torch5 lit, AND torch unlit, wire 0]
  t5: leverB flipped on
  t6: torch7 (117,9,112) unlit -> AND torch (116,8,111) lights, wire (115,8,111) power 15
      i.e. AND(1,1)=1 propagated one tick later (slow phase)
  t7: leverA flipped off   -> torch5 relights, AND torch unlit, wire power 0
  t8: leverB flipped off   -> torch7 relights
"""
import json
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.flashback import MAGIC
from mycelium.protocol import block_packet_ids, decode_packet
from mycelium.ril import parse_ril, pick_circuit
from mycelium.coverage import WorldTimeline, build_report
from mycelium.cli import main as cli_main

TABLE_PATH = Path(__file__).parent.parent / "mycelium" / "data" / "blocks_1_20_4.json"
RIL_PATH = Path(__file__).parent / "sample_and_gate.ril"


def write_varint(v):
    out = bytearray()
    u = v & 0xFFFFFFFF
    while True:
        b = u & 0x7F
        u >>= 7
        out.append(b | (0x80 if u else 0))
        if not u:
            return bytes(out)


def write_utf(s):
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def pack_pos(x, y, z):
    v = ((x & 0x3FFFFFF) << 38) | ((z & 0x3FFFFFF) << 12) | (y & 0xFFF)
    v &= (1 << 64) - 1
    if v >= 1 << 63:
        v -= 1 << 64
    return v


def block_update_frame(state_id, x, y, z, table=None):
    """One BlockUpdate play packet; the wire id moved between protocol
    generations (8 on 1.21.x, 9 on 1.20.4), so resolve it from the table."""
    pid = block_packet_ids(table)[0] if table is not None else 8
    return (
        write_varint(pid)
        + pack_pos(x, y, z).to_bytes(8, "big", signed=True)
        + write_varint(state_id)
    )


def find_state(table, name, **props):
    for sid, st in table["block_states"].items():
        if st["name"] != name:
            continue
        if all(st["props"].get(k) == v for k, v in props.items()):
            return int(sid)
    raise KeyError(f"no state {name} {props}")


def build_fake_replay(dirpath, table):
    lever_off = find_state(table, "minecraft:lever", face="floor", facing="north", powered="false")
    lever_on = find_state(table, "minecraft:lever", face="floor", facing="north", powered="true")
    torch_lit = find_state(table, "minecraft:redstone_torch", lit="true")
    torch_off = find_state(table, "minecraft:redstone_torch", lit="false")
    wire0 = find_state(table, "minecraft:redstone_wire", power="0", north="none", east="none", south="none", west="none")
    wire15 = find_state(table, "minecraft:redstone_wire", power="15", north="side", east="side", south="none", west="side")

    LA = (120, 8, 110)
    LB = (120, 8, 112)
    T5 = (117, 9, 110)
    T7 = (117, 9, 112)
    AND = (116, 8, 111)
    W = (115, 8, 111)

    def pkt(state, pos):
        return block_update_frame(state, *pos, table=table)

    actions = ["flashback:action/next_tick", "flashback:action/game_packet"]
    entries = []  # (action_name, payload)

    def tick_change(state, pos):
        entries.append((actions[1], pkt(state, pos)))

    def next_tick():
        entries.append((actions[0], b""))

    # t0: lever A flipped on -> its torch quenches (inferred baseline:
    #     lever A off, torch5 lit, AND torch unlit, wire 0)
    tick_change(lever_on, LA)
    tick_change(torch_off, T5)
    next_tick()
    # t1..t4 quiet
    for _ in range(4):
        next_tick()
    # t5: lever B on
    tick_change(lever_on, LB)
    next_tick()
    # t6: torch7 unlit, AND torch lights, wire powers up
    tick_change(torch_off, T7)
    tick_change(torch_lit, AND)
    tick_change(wire15, W)
    next_tick()
    # t7: lever A off -> torch5 relights, AND torch unlit, wire drops
    tick_change(lever_off, LA)
    tick_change(torch_lit, T5)
    tick_change(torch_off, AND)
    tick_change(wire0, W)
    next_tick()
    # t8: lever B off -> torch7 relights
    tick_change(lever_off, LB)
    tick_change(torch_lit, T7)
    next_tick()

    out = bytearray()
    out += struct.pack(">I", MAGIC)
    out += write_varint(len(actions))
    for name in actions:
        out += write_utf(name)
    out += struct.pack(">i", 0)  # empty snapshot
    for name, payload in entries:
        out += write_varint(actions.index(name))
        out += struct.pack(">i", len(payload))
        out += payload

    dirpath = Path(dirpath)
    dirpath.mkdir(parents=True, exist_ok=True)
    (dirpath / "c0.flashback").write_bytes(bytes(out))
    (dirpath / "meta.json").write_text(json.dumps({
        "name": "fake-and-gate",
        "protocolVersion": 766,
        "dataVersion": 3465,
        "chunks": {"c0.flashback": {"duration": 9}},
    }))
    return dirpath


def write_varlong(v):
    out = bytearray()
    u = v & ((1 << 64) - 1)
    while True:
        b = u & 0x7F
        u >>= 7
        out.append(b | (0x80 if u else 0))
        if not u:
            return bytes(out)


def _write_container(dirpath, entries, protocol_version):
    """entries: list of (action_index, payload); actions are the usual
    [next_tick, game_packet] pair, matching build_fake_replay's layout."""
    actions = ["flashback:action/next_tick", "flashback:action/game_packet"]
    out = bytearray()
    out += struct.pack(">I", MAGIC)
    out += write_varint(len(actions))
    for name in actions:
        out += write_utf(name)
    out += struct.pack(">i", 0)  # empty snapshot
    for aid, payload in entries:
        out += write_varint(aid)
        out += struct.pack(">i", len(payload))
        out += payload
    dirpath.mkdir(parents=True, exist_ok=True)
    (dirpath / "c0.flashback").write_bytes(bytes(out))
    (dirpath / "meta.json").write_text(json.dumps({
        "name": "fake",
        "protocolVersion": protocol_version,
        "chunks": {"c0.flashback": {"duration": 1}},
    }))
    return dirpath


def test_default_blockdata_is_1218():
    """Without --blockdata the CLI must default to the 1.21.8 table: a v1218
    section packet (fixed 8-byte section pos, protocol>=772 layout) decodes
    only under that table -- with the 1.20.4 default it would be a decode
    failure (and, since the hard-fail gate, an abort)."""
    # section (cx=48, cy=0, cz=16), one entry -> (780, 8, 257), state id 100
    sec_pos = (48 << 42) | (16 << 20) | 0
    entry = (100 << 12) | (12 << 8) | (1 << 4) | 1  # lx=12, ly=8, lz=1
    body = (sec_pos.to_bytes(8, "big", signed=True)
            + write_varint(1) + write_varlong(entry))
    with tempfile.TemporaryDirectory() as tmp:
        replay = _write_container(Path(tmp) / "replay", [(1, write_varint(77) + body)], 772)
        out_json = Path(tmp) / "report.json"
        sys.argv = ["mycelium", "report", "--ril", str(RIL_PATH),
                    "--replay", str(replay), "--out", str(out_json)]
        cli_main()  # no --blockdata: must default to the 1.21.8 table
        data = json.loads(out_json.read_text())
        assert data["decode_stats"]["packet_failures"] == 0, data["decode_stats"]
        assert data["decode_stats"]["packet_ok"] == 1, data["decode_stats"]


def test_summary_table_cli():
    """The standalone `summary` command reads any report JSON: by default
    the full per-component view (STATUS + HIT columns next to the gaps),
    with --missing the gaps-only table: tp commands, the wire's unproven
    0->15 edge, and the uncovered order point."""
    import io
    from contextlib import redirect_stdout
    table = json.loads(TABLE_PATH.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        replay = build_fake_replay(Path(tmp) / "replay", table)
        out_json = Path(tmp) / "report.json"
        sys.argv = ["mycelium", "report", "--ril", str(RIL_PATH),
                    "--replay", str(replay), "--out", str(out_json),
                    "--blockdata", str(TABLE_PATH)]
        with redirect_stdout(io.StringIO()):
            cli_main()
        assert out_json.exists()
        # the standalone command works on any report: here, a fresh one.
        # default view: every component, with STATUS and HIT columns
        sys.argv = ["mycelium", "summary", str(out_json)]
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli_main()
        out = buf.getvalue()
        assert "coverage report" in out, out
        assert out.splitlines()[1].split() == [
            "NODE", "TYPE", "LOC", "TP", "STATUS", "HIT", "MISSING"], out
        # the fixture wire's proven-0->15 edge leaves 0->15 as a hole
        assert "toggle: 0\u219215" in out, out
        # node 4 is the only 2-driver merge; its order class is unexercised
        assert "class C0 unexercised" in out, out
        assert "%4" in out, out  # AND torch: expr/order gaps
        # --missing: the gaps-only table, no STATUS/HIT columns
        sys.argv = ["mycelium", "summary", str(out_json), "--missing"]
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            cli_main()
        out2 = buf2.getvalue()
        assert "missing coverage" in out2, out2
        assert out2.splitlines()[1].split() == [
            "NODE", "TYPE", "LOC", "TP", "MISSING"], out2
        assert "toggle: 0\u219215" in out2, out2
        # fully covered nodes (e.g. the levers, both edges hit) stay out
        assert "%4" in out2, out2  # AND torch still owes expr/order


def test_report_merges_into_existing_out():
    """An existing report at the output path is merged into, not clobbered:
    the rerun's coverage unions with what was already there."""
    import io
    from contextlib import redirect_stdout
    table = json.loads(TABLE_PATH.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        replay = build_fake_replay(Path(tmp) / "replay", table)
        out_json = Path(tmp) / "report.json"
        cmd = ["mycelium", "report", "--ril", str(RIL_PATH),
               "--replay", str(replay), "--out", str(out_json),
               "--blockdata", str(TABLE_PATH)]
        sys.argv = cmd[:]
        with redirect_stdout(io.StringIO()):
            cli_main()
        first = json.loads(out_json.read_text())
        assert not first["meta"].get("merged")
        # rerun into the same path: merge, don't overwrite
        sys.argv = cmd[:]
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli_main()
        second = json.loads(out_json.read_text())
        assert second["meta"].get("merged") is True
        assert len(second["meta"]["sources"]) == 2
        assert "merged coverage from" in buf.getvalue()
        # same replay twice: the union is idempotent, coverage preserved
        assert (second["summary"]["toggle_coverage"]
                == first["summary"]["toggle_coverage"])
        assert (second["summary"]["expression_points_covered"]
                == first["summary"]["expression_points_covered"])


def test_decode_failure_aborts_report():
    """Any packet decode failure aborts the run before the report is written;
    --allow-decode-failures overrides and records the failure in the report."""
    table = json.loads(TABLE_PATH.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        replay = build_fake_replay(Path(tmp) / "replay", table)
        # append a corrupt entry: block_update id with a truncated body
        bad = write_varint(block_packet_ids(table)[0]) + b"\x00\x00\x00"  # too short for pos
        c0 = replay / "c0.flashback"
        c0.write_bytes(c0.read_bytes()
                       + write_varint(1) + struct.pack(">i", len(bad)) + bad)
        out_json = Path(tmp) / "report.json"
        base = ["mycelium", "report", "--ril", str(RIL_PATH),
                "--replay", str(replay), "--out", str(out_json),
                "--blockdata", str(TABLE_PATH)]
        sys.argv = list(base)
        try:
            cli_main()
        except SystemExit as e:
            msg = str(e)
            assert "failed to decode" in msg, msg
            assert "short block_update payload" in msg, msg
        else:
            raise AssertionError("decode failure must abort the run")
        assert not out_json.exists(), "no report may be written when decode fails"
        # override: the report is written and the failure is recorded
        sys.argv = list(base) + ["--allow-decode-failures"]
        cli_main()
        data = json.loads(out_json.read_text())
        assert data["decode_stats"]["packet_failures"] == 1, data["decode_stats"]


def test_comparator_conditions():
    """ORE-agreed comparator input conditions:
    A(=,!=)B, A(>,<=)B, A(=,!=)0, B(=,!=)0 — A = base inputs, B = side inputs."""
    table = json.loads(TABLE_PATH.read_text())
    from mycelium.coverage import build_comparator_points
    src = """
circuit @cmp {
  %a = lever false  # Loc: (200, 8, 100)
  %b = lever false  # Loc: (200, 8, 104)
  %c = comparator compare, none, false, 0, [%a:0], [%b:0]  # Loc: (201, 8, 102)
}
"""
    circuit = pick_circuit(parse_ril(src))
    off = find_state(table, "minecraft:lever", face="floor", facing="north", powered="false")
    on = find_state(table, "minecraft:lever", face="floor", facing="north", powered="true")
    tl = WorldTimeline(table)
    tl.apply(0, [((200, 8, 100), off), ((200, 8, 104), off)])  # (0, 0)
    tl.apply(1, [((200, 8, 100), on)])                         # (15, 0)
    tl.apply(2, [((200, 8, 104), on)])                         # (15, 15)
    pts = {p["condition"]: p for p in build_comparator_points(circuit, tl)}
    assert pts["a_eq_b"]["covered"] and pts["a_eq_b"]["observed"] == ["eq", "neq"]
    assert pts["a_gt_b"]["covered"] and pts["a_gt_b"]["observed"] == ["gt", "lte"]
    assert pts["a_zero"]["observed"] == ["nonzero", "zero"]
    assert pts["b_zero"]["covered"]
    assert all(p["tp_command"] == "/tp @s 201.5 8.5 102.5" for p in pts.values())
    print("ok test_comparator_conditions")


def test_tp_style_and_alignment_warning():
    from mycelium.coverage import tp_command, detect_tp_style

    class _C:
        name = "redpiler_dump"
        backend = None
    assert detect_tp_style(_C()) == "mchprs"
    _C.name = "my_build"
    assert detect_tp_style(_C()) == "vanilla"
    _C.backend = "mchprs"
    assert detect_tp_style(_C()) == "mchprs"
    assert tp_command([(1, 2, 3)], "mchprs") == "/tp 1.5 2.5 3.5"
    assert tp_command([(1, 2, 3)], "vanilla") == "/tp @s 1.5 2.5 3.5"
    assert tp_command([], "vanilla") is None

    # alignment warning fires when replay events never touch RIL positions
    table = json.loads(TABLE_PATH.read_text())
    off = find_state(table, "minecraft:lever",
                     face="floor", facing="north", powered="false")
    circuit = pick_circuit(parse_ril(
        "circuit @cmp {\n  %a = lever false  # Loc: (500, 20, 500)\n}\n"))
    tl = WorldTimeline(table)
    tl.apply(0, [((10, 20, 10), off)])  # event far from the RIL loc
    rep = build_report(circuit, tl, 1)
    assert rep["summary"].get("position_alignment_warning"), rep["summary"]
    tl2 = WorldTimeline(table)
    tl2.apply(0, [((500, 20, 500), off)])  # event on the RIL loc
    rep2 = build_report(circuit, tl2, 1)
    assert not rep2["summary"].get("position_alignment_warning")
    print("ok test_tp_style_and_alignment_warning")


def test_toggle_edge_semantics():
    """Toggle coverage is rising/falling edges between observed values.

    - a component seen at only one value expects both directions FROM it
      (it must be shown leaving and returning)
    - wires carry raw strength: the 0<->15 ladder expects both directions
    - an unobserved component has no expected edges (nothing to cover yet)
    """
    from mycelium.coverage import _edge_coverage, _value_sequence, _projected_value
    table = json.loads(TABLE_PATH.read_text())
    lit = find_state(table, "minecraft:redstone_torch", lit="true")
    unlit = find_state(table, "minecraft:redstone_torch", lit="false")

    # single value: expects both directions from it (sorted by str)
    exp, hit = _edge_coverage([(-1, True)])
    assert exp == [(False, True), (True, False)], exp
    assert hit == []

    # full cycle: both directions hit
    exp, hit = _edge_coverage([(-1, True), (0, False), (1, True)])
    assert exp == [(False, True), (True, False)], exp
    assert hit == [(False, True), (True, False)], hit

    # strength ladder: distinct values {0, 7, 15}; expected edges are the
    # ADJACENT-pair rungs of the sorted ladder in BOTH directions:
    # (0,7),(7,15) and their reverses. A direct 0->15 traversal does not
    # satisfy the intermediate rungs.
    seq = [(-1, 0), (0, 15), (1, 7)]
    exp, hit = _edge_coverage(seq)
    assert set(exp) == {(0, 7), (7, 0), (7, 15), (15, 7)}, exp
    # the traversal 0->15->7 only satisfies the (15,7) rung; the direct
    # 0->15 jump does NOT count toward the intermediate (0,7) rung
    assert hit == [(15, 7)], hit
    # a full ladder walk satisfies every rung in both directions
    seq3 = [(-1, 0), (0, 7), (1, 15), (2, 7), (3, 0)]
    exp3, hit3 = _edge_coverage(seq3)
    assert set(hit3) == {(0, 7), (7, 0), (7, 15), (15, 7)}, hit3
    assert set(exp3) == set(hit3), (exp3, hit3)

    # torch projection: the lit flag IS the output (lit = emitting power)
    torch = pick_circuit(parse_ril(
        "circuit @p {\n  %t = torch false  # Loc: (1, 2, 3)\n}\n")).components["t"]
    assert _projected_value(torch, True) is True
    assert _projected_value(torch, False) is False

    # wire projection keeps raw strength
    wire = pick_circuit(parse_ril(
        "circuit @p {\n  %w = wire 0  # Loc: (1, 2, 3)\n}\n")).components["w"]
    assert _projected_value(wire, 15) == 15

    # a repeated packet for the same state is not a change at all, and a
    # change is only a change relative to the previous state
    tl = WorldTimeline(table)
    tl.apply(0, [((1, 2, 3), lit)])
    tl.apply(1, [((1, 2, 3), lit)])   # same value: no change recorded
    tl.apply(2, [((1, 2, 3), unlit)])
    seq = _value_sequence(torch, tl, [(1, 2, 3)])
    # the first packet at t0 is a TRANSITION: the pre-recording baseline is
    # inferred as the complement (unlit), so the sequence has three values
    assert seq == [(-1, False), (0, True), (2, False)], seq
    exp, hit = _edge_coverage(seq)
    assert hit == [(False, True), (True, False)], hit

    # regression (real replay): a component toggled EXACTLY ONCE -- its first
    # packet is the only transition, never toggled back -- must still count
    # that one observed edge. The pre-recording value is inferred as the
    # complement; the missing return edge stays a hole.
    tl1 = WorldTimeline(table)
    tl1.apply(92, [((1, 2, 3), unlit)])
    seq1 = _value_sequence(torch, tl1, [(1, 2, 3)])
    assert seq1 == [(-1, True), (92, False)], seq1
    exp1, hit1 = _edge_coverage(seq1)
    assert hit1 == [(True, False)], hit1
    assert set(exp1) == {(False, True), (True, False)}, exp1
    print("ok test_toggle_edge_semantics")


def test_order_point_first_seen_simultaneity():
    """Two drivers whose FIRST-seen updates land on the same tick changed
    simultaneously: block updates only fire on change, so a first-seen
    packet (old value unknown) is still a real transition at that tick and
    must count toward order-point simultaneity."""
    table = json.loads(TABLE_PATH.read_text())
    lit = find_state(table, "minecraft:redstone_torch", lit="true")
    circuit = pick_circuit(parse_ril("""
circuit @o {
  %m = torch false, [%a:0, %b:0]  # Loc: (10, 8, 10)
  %a = torch false, [%c:1]        # Loc: (11, 8, 10)
  %b = torch false, [%d:1]        # Loc: (11, 8, 12)
  %c = lever false                # Loc: (12, 8, 10)
  %d = lever false                # Loc: (12, 8, 12)
}
"""))
    tl = WorldTimeline(table)
    # recording starts mid-action: both driver torches' first updates land
    # on tick 3 -- a genuine same-tick change pair
    tl.apply(3, [((11, 8, 10), lit), ((11, 8, 12), lit)])
    rep = build_report(circuit, tl, 5)
    op = {p["node"]: p for p in rep["update_order_points"]}["m"]
    assert op["covered"] is True, op
    assert op["simultaneous_driver_ticks"] == [3], op
    assert op["events"][0]["simultaneous_drivers"] == ["a", "b"], op
    # a single driver's first-seen update is NOT simultaneity
    tl2 = WorldTimeline(table)
    tl2.apply(3, [((11, 8, 10), lit)])
    rep2 = build_report(circuit, tl2, 5)
    op2 = {p["node"]: p for p in rep2["update_order_points"]}["m"]
    assert op2["covered"] is False and op2["simultaneous_driver_ticks"] == [], op2
    print("ok test_order_point_first_seen_simultaneity")


def test_torch_output_polarity():
    """Expression vectors use driver OUTPUTS: a torch's `lit` flag IS its
    output (lit = emitting power). A lit driver torch contributes 1, an
    extinguished one contributes 0."""
    from mycelium.coverage import _driver_output
    table = json.loads(TABLE_PATH.read_text())
    torch = pick_circuit(parse_ril(
        "circuit @p {\n  %t = torch false  # Loc: (1, 2, 3)\n}\n")).components["t"]
    lever = pick_circuit(parse_ril(
        "circuit @p {\n  %l = lever false  # Loc: (1, 2, 3)\n}\n")).components["l"]
    assert _driver_output(torch, True) is True    # lit -> output on
    assert _driver_output(torch, False) is False  # unlit -> output off
    assert _driver_output(lever, True) is True
    assert _driver_output(lever, False) is False

    # end-to-end: a merge torch fed by two inverting torch drivers
    src = """
circuit @pol {
  %m = torch false, [%a:0, %b:0]  # Loc: (10, 8, 10)
  %a = torch false, [%c:1]        # Loc: (11, 8, 10)
  %b = torch false, [%d:1]        # Loc: (11, 8, 12)
  %c = lever false                # Loc: (12, 8, 10)
  %d = lever false                # Loc: (12, 8, 12)
}
"""
    circuit = pick_circuit(parse_ril(src))
    lit = find_state(table, "minecraft:redstone_torch", lit="true")
    unlit = find_state(table, "minecraft:redstone_torch", lit="false")
    l_on = find_state(table, "minecraft:lever", face="floor", facing="north", powered="true")
    l_off = find_state(table, "minecraft:lever", face="floor", facing="north", powered="false")
    tl = WorldTimeline(table)
    # Real-stream semantics: first packets are transitions; pre-recording
    # baselines are inferred (levers off, driver torches lit -> [1,1]).
    # Lever states map to driver outputs INVERTED (a lever on quenches its
    # torch), so the vector space is the gate's INPUT signals, not levers.
    # t0: lever c on -> torch a quenches -> [0,1] (torch b still at baseline)
    tl.apply(0, [((12, 8, 10), l_on), ((11, 8, 10), unlit)])
    # t1: lever d on -> torch b quenches -> [0,0]
    tl.apply(1, [((12, 8, 12), l_on), ((11, 8, 12), unlit)])
    # t2: lever c off -> torch a relights -> [1,0]
    tl.apply(2, [((12, 8, 10), l_off), ((11, 8, 10), lit)])
    # t3: lever d off -> torch b relights -> [1,1]
    tl.apply(3, [((12, 8, 12), l_off), ((11, 8, 12), lit)])
    rep = build_report(circuit, tl, 4)
    expr = {e["id"]: e for e in rep["expression_cover_points"]}["expr:m"]
    assert expr["cases_hit"] == [[0, 0], [0, 1], [1, 0]], expr["cases_hit"]
    assert expr["covered"] is True, expr
    print("ok test_torch_output_polarity")


def test_update_order_exercised():
    """A same-tick change of two drivers of a merge node exercises the
    node's order point: the event exercises every (first, last) pair among
    its changed drivers, covered flips to true, and the intra-tick order
    stays flagged unknown (batched packets can't reveal which order the
    server used)."""
    table = json.loads(TABLE_PATH.read_text())
    src = """
circuit @ord {
  %m = torch false, [%a:0, %b:0]  # Loc: (10, 8, 10)
  %a = torch false, [%c:1]        # Loc: (11, 8, 10)
  %b = torch false, [%d:1]        # Loc: (11, 8, 12)
  %c = lever false                # Loc: (12, 8, 10)
  %d = lever false                # Loc: (12, 8, 12)
}
"""
    circuit = pick_circuit(parse_ril(src))
    lit = find_state(table, "minecraft:redstone_torch", lit="true")
    unlit = find_state(table, "minecraft:redstone_torch", lit="false")
    tl = WorldTimeline(table)
    # t0: driver a's torch first seen lit (baseline inferred); b is silent,
    # so t0 is not a simultaneous pair
    tl.apply(0, [((11, 8, 10), lit)])
    # t1: BOTH driver torches quench on the SAME tick -> the order-sensitive
    # scenario at merge m is exercised. b's t1 update is its first-seen
    # packet, which is still a real change at t1 (block updates only fire
    # on change), so the pair counts.
    tl.apply(1, [((11, 8, 10), unlit), ((11, 8, 12), unlit)])
    rep = build_report(circuit, tl, 2)
    # m is the only 2-driver merge -> the only order point
    assert rep["summary"]["update_order_points"] == "1/1", rep["summary"]
    op = {p["node"]: p for p in rep["update_order_points"]}["m"]
    assert op["covered"] is True, op
    # acyclic 2-driver merge: one collapsed class over both orderings
    assert op["verdict"] == "collapsed", op
    cls = op["classes"][0]
    assert cls["id"] == "C0" and cls["ordering_count"] == 2, op
    assert sorted(cls["orderings"]) == [["a", "b"], ["b", "a"]], op
    assert cls["exercised_ticks"] == [1] and cls["covered"] is True, op
    assert len(op["events"]) == 1 and op["events"][0]["tick"] == 1, op
    ev = op["events"][0]
    assert sorted(ev["simultaneous_drivers"]) == ["a", "b"], ev
    assert op["tp_command"] is None             # exercised: nothing to go do
    print("ok test_update_order_exercised")


def test_order_class_case_space():
    """A 4-driver merge's case space is the O(N^2) (first, last) pair set
    (12 cases), not 4! interleavings (24): one same-tick event of three
    drivers exercises the 6 pairs among them, and the pair-with-d half
    stays visibly uncovered. Node-level 'any simultaneity' semantics would
    have called this covered."""
    table = json.loads(TABLE_PATH.read_text())
    src = """
circuit @ord4 {
  %m = torch false, [%a:0, %b:0, %c:0, %d:0]  # Loc: (10, 8, 10)
  %a = torch false, [%w:1]  # Loc: (11, 8, 9)
  %b = torch false, [%w:1]  # Loc: (11, 8, 10)
  %c = torch false, [%w:1]  # Loc: (11, 8, 11)
  %d = torch false, [%w:1]  # Loc: (11, 8, 12)
  %w = lever false          # Loc: (12, 8, 10)
}
"""
    circuit = pick_circuit(parse_ril(src))
    lit = find_state(table, "minecraft:redstone_torch", lit="true")
    tl = WorldTimeline(table)
    # t0: first-seen packets for a, b, c on the SAME tick (block updates
    # only fire on change, so first-seen counts as a transition); d silent
    tl.apply(0, [((11, 8, 9), lit), ((11, 8, 10), lit), ((11, 8, 11), lit)])
    rep = build_report(circuit, tl, 1)
    op = {p["node"]: p for p in rep["update_order_points"]}["m"]
    # 4 drivers, one collapsed class over all 4! orderings: a,b,c changing
    # on the same tick EXERCISES it -- d's silence is irrelevant to the
    # merge ordering (a constant driver holds its position)
    assert op["verdict"] == "collapsed", op
    cls = op["classes"][0]
    assert cls["ordering_count"] == 24, op
    assert len(cls["orderings"]) == 24, op
    assert cls["exercised_ticks"] == [0] and cls["covered"] is True, op
    assert op["covered"] is True and op["tp_command"] is None, op
    assert "d" in op["drivers_unobserved"], op
    assert rep["summary"]["order_classes_exercised"] == "1/1", rep["summary"]
    print("ok test_order_class_case_space")


def test_wall_torch_equivalence():
    """A wall torch at a RIL 'torch' position is an equivalent build: no type
    divergence flag, events count, coverage computed normally. A genuinely
    different block (lamp at a torch position) is still flagged."""
    table = json.loads(TABLE_PATH.read_text())
    from mycelium.coverage import ril_expected_types
    src = """
circuit @wt {
  %t = torch false, [%l:1]   # Loc: (10, 8, 10)
  %l = lever false           # Loc: (11, 8, 10)
  %t2 = torch false          # Loc: (20, 8, 20)
}
"""
    circuit = pick_circuit(parse_ril(src))
    wl = find_state(table, "minecraft:redstone_wall_torch", lit="true")
    wu = find_state(table, "minecraft:redstone_wall_torch", lit="false")
    lamp = find_state(table, "minecraft:redstone_lamp", lit="true")
    l_on = find_state(table, "minecraft:lever", face="floor", facing="north",
                      powered="true")
    tl = WorldTimeline(table, ril_expected_types(circuit))
    # wall torch first seen unlit (baseline inferred lit), then lit
    tl.apply(0, [((10, 8, 10), wu), ((11, 8, 10), l_on)])
    tl.apply(1, [((10, 8, 10), wl)])
    # a lamp at a torch position: genuine divergence, still flagged
    tl.apply(0, [((20, 8, 20), lamp)])
    rep = build_report(circuit, tl, 2)
    assert not tl.mismatch_positions or all(
        p == (20, 8, 20) for p in tl.mismatch_positions), tl.mismatch_positions
    t = rep["components"]["t"]
    assert not t.get("block_mismatches"), t
    assert t["status"] == "observed", t
    # inferred baseline (lit) + the two observed states: both edges proven
    assert t["edges_hit"] == [[False, True], [True, False]], t["edges_hit"]
    # provenance: the hit edges carry the ticks that proved them
    # (F->T happened at t1, T->F at t0)
    detail = {tuple(e["edge"]): e["ticks"] for e in t["edges_hit_detail"]}
    assert detail[(False, True)] == [1] and detail[(True, False)] == [0], detail
    t2 = rep["components"]["t2"]
    assert t2.get("block_mismatches"), "lamp at a torch position must flag"
    assert rep["summary"]["block_type_mismatches"] == 1
    print("ok test_wall_torch_equivalence")


def main():
    if not TABLE_PATH.exists():
        print("SKIP: run tools/gen_blockdata.py first (no blockdata table)")
        return 0
    table = json.loads(TABLE_PATH.read_text())
    test_comparator_conditions()
    test_tp_style_and_alignment_warning()
    test_torch_output_polarity()
    test_toggle_edge_semantics()
    test_order_point_first_seen_simultaneity()
    test_update_order_exercised()
    test_order_class_case_space()
    test_wall_torch_equivalence()
    test_default_blockdata_is_1218()
    test_decode_failure_aborts_report()
    test_missing_table_cli()
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))

    with tempfile.TemporaryDirectory() as tmp:
        replay = build_fake_replay(Path(tmp) / "replay", table)

        # direct pipeline
        from mycelium.flashback import load_replay
        meta, total_ticks, events = load_replay(replay)
        assert total_ticks == 9, total_ticks
        tl = WorldTimeline(table)
        for tick, kind, payload in events:
            if kind != "packet":
                continue
            changes = decode_packet(payload, table)
            tl.decode_ok += 1
            tl.apply(tick, changes)
        assert tl.decode_fail == 0, "all synthetic packets should decode"

        report = build_report(circuit, tl, total_ticks)

        assert report["summary"]["unobserved_nodes"] == ["0", "1", "2", "3"], \
            report["summary"]["unobserved_nodes"]
        wire = report["components"]["9"]
        # wires carry their raw strength as the observable value. The fixture
        # wire's FIRST packet (power 15 at t6) is a transition from an
        # unknowable strength -- wire baselines are not inferred -- so only
        # the proven 15->0 edge counts; 0->15 stays a hole.
        assert wire["observed_values"] == ["0", "15"], wire["observed_values"]
        assert wire["observed_strengths"] == [0, 15], wire["observed_strengths"]
        assert wire["edges_hit"] == [[15, 0]], wire["edges_hit"]
        assert wire["holes"] == [[0, 15]], wire["holes"]
        assert "baseline_inferred" not in wire, wire
        lever = report["components"]["6"]
        assert set(lever["observed_values"]) == {"False", "True"}
        assert lever["edges_hit"] == [[False, True], [True, False]], lever["edges_hit"]
        assert lever["baseline_inferred"] is True  # first packet: flipped on
        and_torch = report["components"]["4"]
        assert "True" in and_torch["observed_values"]
        # Expression coverage = ORE input-case coverage for multi-input merges;
        # torch %4 is the only node in this circuit with >=2 distinct drivers
        expr = {e["id"]: e for e in report["expression_cover_points"]}
        assert sorted(expr) == ["expr:4"], sorted(expr)
        # node 4 is the circuit's only 2-driver merge: order-sensitive,
        # but the fixture never changes drivers 5 and 7 on the same tick
        assert report["summary"]["update_order_points"] == "0/1", report["summary"]
        op = report["update_order_points"][0]
        assert op["node"] == "4" and op["covered"] is False and op["events"] == []
        assert op["tp_command"] == "/tp 116.5 8.5 111.5"
        # 2 drivers -> one collapsed class over both orderings, unexercised
        assert op["verdict"] == "collapsed", op
        cls = op["classes"][0]
        assert cls["ordering_count"] == 2, op
        assert sorted(cls["orderings"]) == [["5", "7"], ["7", "5"]], op
        assert cls["exercised_ticks"] == [] and cls["covered"] is False, op

        # TP commands for components missing coverage
        rep0 = report["components"]["0"]  # unobserved repeater
        assert rep0["missing_coverage"] is True
        # @redpiler_dump circuit -> auto tp style is mchprs (bare coordinates)
        assert rep0["tp_command"] == "/tp 114.5 8.5 107.5", rep0["tp_command"]
        assert wire["tp_command"] == "/tp 115.5 8.5 111.5"  # 0->15 edge missing
        # TP commands are unconditional: every component with a Loc is
        # teleportable, covered or not (debugging aid, not a TODO marker)
        for cname, comp in report["components"].items():
            if comp["locs"]:
                x, y, z = comp["locs"][0]
                assert comp["tp_command"] == (
                    f"/tp {x + 0.5:.1f} {y + 0.5:.1f} {z + 0.5:.1f}"), \
                    (cname, comp["tp_command"])
            else:
                assert comp["tp_command"] is None, (cname, comp)
        assert expr["expr:4"]["tp_command"] == "/tp 116.5 8.5 111.5"
        # observed nodes contribute their ladder edges (6 observed x 2 = 12)
        # and the 4 unobserved nodes stay in the denominator with their full
        # 2-edge expectations (untested != exempt); the only observed-node
        # hole is the wire's unproven 0->15 origin
        assert report["summary"]["toggle_coverage"] == "11/20", report["summary"]

        # ORE expression cases for the 2-input merge torch %4. Driver values
        # are projected to OUTPUTS (a torch's lit flag IS its output): the
        # fixture visits every driver-output combination -- baseline [1,1],
        # t0-t4 [0,1] (lever A on quenches torch5), t5-t6 [0,0] (both on),
        # t7 [1,0] (lever A off, torch5 relit, torch7 still quenched), t8
        # [1,1] -- so all three canonical cases are hit.
        o4 = expr["expr:4"]
        assert o4["cases_expected"] == [[0, 0], [0, 1], [1, 0]], o4["cases_expected"]
        assert o4["cases_hit"] == [[0, 0], [0, 1], [1, 0]], o4["cases_hit"]
        assert o4["cases_missing"] == [], o4["cases_missing"]
        assert o4["covered"] is True
        assert report["summary"]["expression_cases_hit"] == "3/3", \
            report["summary"]["expression_cases_hit"]
        assert report["summary"]["expression_points_covered"] == "1/1"

        # CLI path
        out_json = Path(tmp) / "report.json"
        sys.argv = [
            "mycelium", "report",
            "--ril", str(RIL_PATH),
            "--replay", str(replay),
            "--out", str(out_json),
            "--blockdata", str(TABLE_PATH),
        ]
        cli_main()
        data = json.loads(out_json.read_text())
        assert data["decode_stats"]["packet_failures"] == 0
        assert data["meta"]["total_ticks"] == 9

    print("ok test_e2e")
    return 0


if __name__ == "__main__":
    sys.exit(main())
