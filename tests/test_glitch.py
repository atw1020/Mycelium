"""Glitch suppression tests: settle guard (RIL-topology windows) and
clock sync (set_time epoch sampling).

A glitch here means the classic unsynchronized-gate case: an output that
briefly violates its settled value because its drivers arrived on
different ticks, then bounces back. Such excursions must not count as
coverage evidence; they are logged in glitch_suppression.suppressed
instead. Genuine sequential changes and persistent state changes must
survive (the guard errs toward under-counting, never toward eating real
coverage).
"""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.ril import parse_ril, pick_circuit
from mycelium.coverage import (
    WorldTimeline, build_report, component_depths, settle_windows,
    scan_clock_ticks, _glitch_spikes,
)

TABLE_PATH = Path(__file__).parent.parent / "mycelium" / "data" / "blocks_1_20_4.json"

# merge torch m fed by driver torches a, b (fed by levers c, d):
#   depths c,d = 0; a,b = 1; m = 2  ->  K_m = 1 (max driver depth)
SRC = """
circuit @g {
  %m = torch false, [%a:0, %b:0]  # Loc: (10, 8, 10)
  %a = torch false, [%c:1]        # Loc: (11, 8, 10)
  %b = torch false, [%d:1]        # Loc: (11, 8, 12)
  %c = lever false                # Loc: (12, 8, 10)
  %d = lever false                # Loc: (12, 8, 12)
}
"""
M, A, B, C, D = (10, 8, 10), (11, 8, 10), (11, 8, 12), (12, 8, 10), (12, 8, 12)


def _states(table):
    def find(name, **props):
        for sid, st in table["block_states"].items():
            if st["name"] != name:
                continue
            if all(st["props"].get(k) == v for k, v in props.items()):
                return int(sid)
        raise KeyError(f"no state {name} {props}")
    return {
        "lit": find("minecraft:redstone_torch", lit="true"),
        "unlit": find("minecraft:redstone_torch", lit="false"),
        "l_on": find("minecraft:lever", face="floor", facing="north",
                     powered="true"),
        "l_off": find("minecraft:lever", face="floor", facing="north",
                      powered="false"),
    }


def test_component_depths():
    """Hop depth from primary inputs; cyclic topologies terminate (capped)."""
    circuit = pick_circuit(parse_ril(SRC))
    depth = component_depths(circuit)
    assert depth == {"m": 2, "a": 1, "b": 1, "c": 0, "d": 0}, depth

    # chain: repeater chain depths grow by 1 per hop
    chain = pick_circuit(parse_ril("""
circuit @chain {
  %0 = repeater 4, false, false, false, [%1:0], []  # Loc: (1, 8, 1)
  %1 = repeater 4, true, false, false, [%2:0], []   # Loc: (1, 8, 2)
  %2 = lever false                                  # Loc: (1, 8, 3)
}
"""))
    assert component_depths(chain) == {"0": 2, "1": 1, "2": 0}

    # torch loop (odd inverter cycle): bounded, terminates
    loop = pick_circuit(parse_ril("""
circuit @loop {
  %x = torch false, [%y:1]  # Loc: (1, 8, 1)
  %y = torch false, [%x:1]  # Loc: (2, 8, 1)
}
"""))
    d = component_depths(loop)
    assert all(v <= len(loop.order) + 1 for v in d.values()), d
    print("ok test_component_depths")


def test_settle_guard_suppresses_glitch():
    """A transient output excursion inside the settle window (driver
    transitioned 1 tick ago, output bounces back within K+1) is excluded
    from toggle evidence and logged; with the guard off it counts."""
    table = json.loads(TABLE_PATH.read_text())
    s = _states(table)
    circuit = pick_circuit(parse_ril(SRC))

    tl = WorldTimeline(table)
    tl.apply(0, [(A, s["lit"]), (B, s["lit"])])       # drivers first seen lit
    tl.apply(1, [(C, s["l_on"]), (A, s["unlit"])])    # lever c on -> a quenches
    tl.apply(2, [(M, s["lit"])])                      # GLITCH: m lights early
    tl.apply(4, [(M, s["unlit"])])                    # bounce back (settled)
    tl.apply(8, [(M, s["lit"])])                      # genuine toggle later

    # windows: K_m = 1, suspect ticks = (1, 2] = {2}; K of a,b = 0
    wins = settle_windows(circuit, tl)
    assert wins["m"]["K"] == 1 and wins["m"]["suspect"] == {2}, wins["m"]
    assert wins["a"]["K"] == 0 and wins["a"]["suspect"] == set()

    rep = build_report(circuit, tl, 9)
    m = rep["components"]["m"]
    # the glitch pair (F,T)@2 / (T,F)@4 produced NO edges; only the genuine
    # toggle at t8 counts, and its return edge stays a hole
    assert m["edges_hit"] == [[False, True]], m["edges_hit"]
    assert m["holes"] == [[True, False]], m["holes"]
    assert m["observed_values"] == ["False", "True"], m["observed_values"]
    gs = rep["glitch_suppression"]
    assert gs["settle_guard"]["enabled"] is True
    assert gs["settle_guard"]["per_node"]["m"] == {
        "K": 1, "drivers": ["a", "b"]}, gs["settle_guard"]["per_node"]
    assert len(gs["suppressed"]) == 1, gs["suppressed"]
    e = gs["suppressed"][0]
    assert (e["node"], e["tick"], e["stage"], e["reasons"], e["value"]) == (
        "m", 2, "toggle", ["settle-excursion"], "True"), e
    assert rep["summary"]["glitches_suppressed"] == 1
    # driver torch a toggled both ways on its own (K=0: never suppressed)
    a = rep["components"]["a"]
    assert a["edges_hit"] == [[False, True], [True, False]], a["edges_hit"]

    # control: guard off -> the glitch edges count as coverage
    rep_off = build_report(circuit, tl, 9, settle_guard="off")
    m_off = rep_off["components"]["m"]
    assert m_off["edges_hit"] == [[False, True], [True, False]], m_off["edges_hit"]
    assert rep_off["glitch_suppression"]["suppressed"] == []
    assert rep_off["summary"]["glitches_suppressed"] == 0

    # uniform K override: K=0 disables windows everywhere
    rep_k0 = build_report(circuit, tl, 9, settle_guard=0)
    assert rep_k0["components"]["m"]["edges_hit"] == [
        [False, True], [True, False]], rep_k0["components"]["m"]["edges_hit"]
    assert rep_k0["glitch_suppression"]["suppressed"] == []
    print("ok test_settle_guard_suppresses_glitch")


def test_settle_guard_keeps_real_changes():
    """Over-suppression regression: sequential driver changes, vectors that
    do not bounce back, and persistent toggles 1 tick after a driver change
    are all kept even inside the settle window."""
    table = json.loads(TABLE_PATH.read_text())
    s = _states(table)
    circuit = pick_circuit(parse_ril(SRC))

    tl = WorldTimeline(table)
    tl.apply(0, [(A, s["lit"]), (B, s["lit"])])   # drivers first seen lit
    tl.apply(1, [(C, s["l_on"]), (A, s["unlit"])])  # sequential: a quenches
    tl.apply(2, [(D, s["l_on"]), (B, s["unlit"])])  # sequential: b quenches
    tl.apply(4, [(C, s["l_off"]), (A, s["lit"])])   # a relights
    tl.apply(5, [(M, s["lit"])])                    # m responds 1 tick after
                                                    # its driver: PERSISTS
                                                    # (end of replay)
    rep = build_report(circuit, tl, 6)
    assert rep["glitch_suppression"]["suppressed"] == [], (
        rep["glitch_suppression"]["suppressed"])
    m = rep["components"]["m"]
    # m's first packet is at t5 -> inferred baseline unlit -> one proven edge
    assert m["edges_hit"] == [[False, True]], m["edges_hit"]
    # expression vectors built from sequential changes are kept whole
    expr = {e["id"]: e for e in rep["expression_cover_points"]}["expr:m"]
    assert [0, 0] in expr["observed_vectors"], expr["observed_vectors"]
    assert [0, 1] in expr["observed_vectors"], expr["observed_vectors"]
    print("ok test_settle_guard_keeps_real_changes")


def test_expression_vector_spike():
    """A driver vector that appears only as a transient excursion inside the
    settle window does not earn expression-case coverage."""
    table = json.loads(TABLE_PATH.read_text())
    s = _states(table)
    circuit = pick_circuit(parse_ril(SRC))

    tl = WorldTimeline(table)
    tl.apply(0, [(A, s["lit"]), (B, s["lit"])])          # vec [1,1]
    tl.apply(1, [(B, s["unlit"])])                       # vec [1,0] (real)
    tl.apply(2, [(A, s["unlit"]), (B, s["lit"])])        # vec [0,1] GLITCH
    tl.apply(3, [(A, s["lit"]), (B, s["unlit"])])        # vec [1,0] bounce

    rep = build_report(circuit, tl, 4)
    expr = {e["id"]: e for e in rep["expression_cover_points"]}["expr:m"]
    # the glitch vector [0,1] is suppressed -> its one-hot case stays missing
    assert [0, 1] not in expr["observed_vectors"], expr["observed_vectors"]
    assert expr["cases_hit"] == [[0, 0], [1, 0]], expr["cases_hit"]
    assert expr["cases_missing"] == [[0, 1]], expr["cases_missing"]
    e = rep["glitch_suppression"]["suppressed"][0]
    assert (e["node"], e["tick"], e["stage"], e["value"]) == (
        "m", 2, "expression", [0, 1]), e

    # control: guard off -> the glitch vector counts and covers the case
    rep_off = build_report(circuit, tl, 4, settle_guard="off")
    expr_off = {e["id"]: e for e in
                rep_off["expression_cover_points"]}["expr:m"]
    assert expr_off["cases_hit"] == [[0, 0], [0, 1], [1, 0]], expr_off
    print("ok test_expression_vector_spike")


def test_clock_sync_filter():
    """Clock sync keeps transitions only at epoch boundaries (b, b+1);
    an every-tick clock degenerates to pass-through."""
    table = json.loads(TABLE_PATH.read_text())
    s = _states(table)
    circuit = pick_circuit(parse_ril(SRC))

    tl = WorldTimeline(table)
    tl.apply(0, [(A, s["lit"]), (B, s["lit"])])  # drivers first seen only:
                                                 # no real driver transitions
                                                 # -> no settle windows fire
    tl.apply(2, [(M, s["lit"])])                 # off-clock  -> suppressed
    tl.apply(10, [(M, s["unlit"])])              # boundary   -> kept
    tl.apply(11, [(M, s["lit"])])                # guard tick -> kept
    tl.apply(12, [(M, s["unlit"])])              # off-clock  -> suppressed
    tl.apply(20, [(M, s["lit"])])                # boundary   -> kept
    tl.apply(21, [(M, s["unlit"])])              # guard tick -> kept

    rep = build_report(circuit, tl, 22, clock_ticks=[0, 10, 20])
    m = rep["components"]["m"]
    # kept samples: (-1,F) baseline, (10,F), (11,T), (20,T), (21,F)
    # -> deduped: F(-1), T@11, F@21 -> both edges proven
    assert m["edges_hit"] == [[False, True], [True, False]], m["edges_hit"]
    cs = rep["glitch_suppression"]["clock_sync"]
    assert cs["enabled"] and cs["active"] and cs["clock_events"] == 3, cs
    sup = rep["glitch_suppression"]["suppressed"]
    assert [(e["tick"], e["reasons"]) for e in sup] == [
        (2, ["clock"]), (12, ["clock"])], sup

    # every-tick clock: every tick is a boundary -> pass-through
    rep_all = build_report(circuit, tl, 22, clock_ticks=list(range(22)))
    assert rep_all["glitch_suppression"]["suppressed"] == []
    assert rep_all["components"]["m"]["edges_hit"] == [
        [False, True], [True, False]]

    # requested but no clock events: inactive, nothing suppressed by clock
    rep_none = build_report(circuit, tl, 22, clock_ticks=[])
    assert rep_none["glitch_suppression"]["clock_sync"]["active"] is False
    assert rep_none["glitch_suppression"]["suppressed"] == []
    print("ok test_clock_sync_filter")


def write_varint(v):
    out = bytearray()
    u = v & 0xFFFFFFFF
    while True:
        b = u & 0x7F
        u >>= 7
        out.append(b | (0x80 if u else 0))
        if not u:
            return bytes(out)


def test_scan_clock_ticks():
    """set_time detection: id + time (and optional clock id), consumed
    exactly. Non-set_time frames (including the fixed-long frames seen in
    real recordings) and body-only frames are not detected."""
    table = {"packet_ids": {"minecraft:set_time": 106}}
    st = write_varint(106)
    time_v = write_varint(5236)
    cid = write_varint(0)
    impostor = st + struct.pack(">q", 5236) * 2 + b"\x01"  # 18-byte frames
    events = [
        (5, "packet", st + time_v),                    # id + time: detect
        (9, "packet", st + time_v + cid),              # + clock id: detect
        (13, "packet", impostor),                      # wrong shape: reject
        (17, "packet", write_varint(8) + time_v),      # other packet: reject
        (21, "packet", time_v),                        # body-only: reject
        (25, "other", "flashback:action/next_tick"),   # not a packet
        (30, "packet", None),                          # empty payload
    ]
    assert scan_clock_ticks(events, table) == [5, 9]
    # table without the id: nothing to find
    assert scan_clock_ticks(events, {"packet_ids": {}}) == []
    print("ok test_scan_clock_ticks")


def test_merge_glitch_records():
    """Merging reports concatenates suppressed samples with source labels
    (deduped), keeps per-node configs, and counts the total."""
    table = json.loads(TABLE_PATH.read_text())
    s = _states(table)
    circuit = pick_circuit(parse_ril(SRC))

    def one_glitch_report(glitch_tick):
        # driver transition one tick before the glitch keeps it inside the
        # settle window (K_m = 1 -> suspect ticks = {glitch_tick})
        tl = WorldTimeline(table)
        tl.apply(0, [(A, s["lit"]), (B, s["lit"])])
        tl.apply(glitch_tick - 1, [(C, s["l_on"]), (A, s["unlit"])])
        tl.apply(glitch_tick, [(M, s["lit"])])
        tl.apply(glitch_tick + 2, [(M, s["unlit"])])
        return build_report(circuit, tl, glitch_tick + 3)

    from mycelium.merge import merge_reports
    ra = one_glitch_report(2)
    rb = one_glitch_report(6)
    assert len(ra["glitch_suppression"]["suppressed"]) == 1
    assert len(rb["glitch_suppression"]["suppressed"]) == 1
    merged = merge_reports(ra, rb, label_a="ra", label_b="rb")
    sup = merged["glitch_suppression"]["suppressed"]
    assert len(sup) == 2, sup
    assert {(e["source"], e["tick"]) for e in sup} == {("ra", 2), ("rb", 6)}
    assert merged["summary"]["glitches_suppressed"] == 2
    assert merged["glitch_suppression"]["settle_guard"]["per_node"]["m"]["K"] == 1
    # merging a report with itself (via --into) does not duplicate entries
    again = merge_reports(merged, ra, label_a="m1", label_b="ra")
    ticks = {(e["source"], e["tick"]) for e in
             again["glitch_suppression"]["suppressed"]}
    assert ("ra", 2) in ticks and ("rb", 6) in ticks
    print("ok test_merge_glitch_records")


def test_glitch_spikes_unit():
    """Unit checks of the excursion rule itself."""
    seq = [(-1, False), (2, True), (4, False), (8, True)]
    # window active at 2, bounce back within K+1=2 -> spike
    assert _glitch_spikes(seq, {2}, 1) == {1}
    # window inactive -> nothing
    assert _glitch_spikes(seq, {3}, 1) == set()
    # K=0 disables the check entirely
    assert _glitch_spikes(seq, {2}, 0) == set()
    # bounce beyond K+1 -> kept (persisted past the guard bound)
    assert _glitch_spikes([(-1, False), (2, True), (6, False)], {2}, 1) == set()
    # trailing sample (no revert observed) -> kept
    assert _glitch_spikes([(-1, False), (2, True)], {2}, 1) == set()
    # the baseline sample itself is never a spike, even when its tick is
    # in the suspect set (there is no predecessor to bounce back to)
    assert _glitch_spikes([(-1, True), (2, False), (4, True)], {-1}, 5) == set()
    # an in-window excursion that reverts TO the baseline is a spike
    assert _glitch_spikes([(-1, True), (2, False), (4, True)], {2}, 5) == {1}
    print("ok test_glitch_spikes_unit")


def main():
    if not TABLE_PATH.exists():
        print("SKIP: run tools/gen_blockdata.py first (no blockdata table)")
        return 0
    test_component_depths()
    test_glitch_spikes_unit()
    test_settle_guard_suppresses_glitch()
    test_settle_guard_keeps_real_changes()
    test_expression_vector_spike()
    test_clock_sync_filter()
    test_scan_clock_ticks()
    test_merge_glitch_records()
    print("ok test_glitch")
    return 0


if __name__ == "__main__":
    sys.exit(main())
