"""End-to-end tests against the real AND-gate RIL + Flashback replays.

Fixtures live in tests/data/ (committed copies of the user's actual files):
  and_gate.ril            -- MCHPRS redpiler dump of the AND gate
  and_gate_replay.zip     -- Flashback export: full truth-table run
                             (161 ticks, protocol 772 / MC 1.21.8)
  mismatched_world_replay.zip -- Flashback export recorded in a DIFFERENT
                             world/build than the RIL describes (exercises
                             the position-alignment warning)

These are the ground-truth regression tests: if a decoder or coverage
change breaks real-world behaviour, these fail.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.ril import parse_ril, pick_circuit
from mycelium.flashback import load_replay
from mycelium.protocol import decode_packet, read_varint
from mycelium.coverage import WorldTimeline, build_report, TYPE_TO_BLOCK

DATA = Path(__file__).parent / "data"
RIL_PATH = DATA / "and_gate.ril"
REPLAY_PATH = DATA / "and_gate_replay.zip"
MISMATCH_REPLAY = DATA / "mismatched_world_replay.zip"
TABLE_1218 = Path(__file__).parent.parent / "mycelium" / "data" / "blocks_1_21_8.json"

BLOCK_PACKET_IDS = None  # resolved per-table below


def _load(table_path):
    return json.loads(Path(table_path).read_text())


def _timeline(table, circuit, replay_path):
    """Decode a replay into a WorldTimeline with RIL type expectations."""
    global BLOCK_PACKET_IDS
    meta, ticks, events = load_replay(replay_path)
    from mycelium.protocol import (PACKET_BLOCK_UPDATE, PACKET_SECTION_BLOCKS_UPDATE,
                                   PACKET_BLOCK_ENTITY_DATA)
    block_ids = {PACKET_BLOCK_UPDATE, PACKET_SECTION_BLOCKS_UPDATE,
                 PACKET_BLOCK_ENTITY_DATA}
    known_ids = set(table.get("packet_ids", {}).values())
    from mycelium.coverage import ril_expected_types
    tl = WorldTimeline(table, ril_expected_types(circuit))
    for tick, kind, payload in events:
        if kind != "packet":
            continue
        try:
            pid, _ = read_varint(payload, 0)
        except ValueError:
            pid = None
        if pid in known_ids and pid not in block_ids:
            tl.decode_skipped += 1
            continue
        tl.decode_ok += 1
        tl.apply(tick, decode_packet(payload, table))
    return meta, ticks, tl


def test_real_replay_decodes():
    """All block packets in the real 1.21.8 replay decode cleanly."""
    table = _load(TABLE_1218)
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))
    meta, ticks, tl = _timeline(table, circuit, REPLAY_PATH)
    assert meta["version_string"] == "1.21.8"
    assert ticks == 161, ticks
    assert tl.decode_fail == 0, f"{tl.decode_fail} block packets failed to decode"
    assert tl.decode_ok >= 10
    print("ok test_real_replay_decodes")


def test_real_replay_all_nodes_observed():
    """Every RIL node is observed in the full truth-table run.

    Node 1's position holds a WALL torch in the build while the RIL says
    torch: wall torches are alias-equivalent builds, so the events count and
    NO type divergence is flagged.
    """
    table = _load(TABLE_1218)
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))
    meta, ticks, tl = _timeline(table, circuit, REPLAY_PATH)
    rep = build_report(circuit, tl, ticks)
    assert rep["summary"]["unobserved_nodes"] == [], rep["summary"]
    n1 = rep["components"]["1"]
    assert not n1.get("block_mismatches"), \
        "wall torch at a torch position is an equivalent build, not a mismatch"
    assert not rep["summary"].get("block_type_mismatches")
    # node 1 is the circuit's only 2-driver merge: order-sensitive, but no
    # two driver torches ever changed on the same tick in this replay
    # (driver changes land at t34/t68/t92/t120 -- all distinct ticks)
    assert rep["summary"]["update_order_points"] == "0/1", rep["summary"]
    op = {p["node"]: p for p in rep["update_order_points"]}["1"]
    assert op["covered"] is False and op["events"] == [], op
    # 2 drivers -> one collapsed class over both orderings, unexercised
    assert op["verdict"] == "collapsed", op
    cls = op["classes"][0]
    assert cls["ordering_count"] == 2, op
    assert sorted(cls["orderings"]) == [["2", "3"], ["3", "2"]], op
    assert cls["exercised_ticks"] == [], op
    print("ok test_real_replay_all_nodes_observed")


def test_real_replay_expression_case():
    """All three ORE input cases of the AND output torch are hit.

    Vectors are driver OUTPUTS (a torch's lit flag IS its output: lit =
    emitting power), and pre-recording baselines are inferred as the
    complement of each component's first packet, so the replay's windows
    evaluate to:
      t<34    both driver torches lit (levers off) -> [1,1] (not canonical)
      t34-67  lever A on  (torch A quenched)       -> [0,1]
      t68-91  both lit again                       -> [1,1]
      t92-119 lever B on  (torch B quenched)       -> [1,0]
      t120+   both levers on (both quenched)       -> [0,0]
    """
    table = _load(TABLE_1218)
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))
    meta, ticks, tl = _timeline(table, circuit, REPLAY_PATH)
    rep = build_report(circuit, tl, ticks)
    expr = {e["id"]: e for e in rep["expression_cover_points"]}["expr:1"]
    assert expr["cases_hit"] == [[0, 0], [0, 1], [1, 0]], expr["cases_hit"]
    assert expr["covered"] is True, expr
    assert [1, 1] in expr["observed_vectors"], expr["observed_vectors"]
    print("ok test_real_replay_expression_case")


def test_real_replay_single_transition_edge():
    """The torch at (777,9,259) is toggled exactly once in the replay (lit
    -> unlit at t92; lever B is never flipped back). That one observed
    transition must count as one HIT edge -- the pre-recording lit state is
    inferred as the complement -- and the missing return edge stays a hole.

    Regression: the first packet at a position is itself a transition, so
    using the first-seen value as the pre-recording baseline collapsed the
    only change into the baseline and reported zero edges.
    """
    table = _load(TABLE_1218)
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))
    meta, ticks, tl = _timeline(table, circuit, REPLAY_PATH)
    rep = build_report(circuit, tl, ticks)
    n3 = rep["components"]["3"]
    assert n3["edges_hit"] == [[True, False]], n3["edges_hit"]
    assert n3["holes"] == [[False, True]], n3["holes"]
    assert n3["baseline_inferred"] is True, n3
    assert n3["observed_values"] == ["False"], n3["observed_values"]
    print("ok test_real_replay_single_transition_edge")


def test_real_replay_toggle_summary():
    """Toggle summary is reported as hits/total, and per-component holes
    are consistent with observed values."""
    table = _load(TABLE_1218)
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))
    meta, ticks, tl = _timeline(table, circuit, REPLAY_PATH)
    rep = build_report(circuit, tl, ticks)
    tc = rep["summary"]["toggle_coverage"]
    hit, total = tc.split("/")
    assert total == str(2 * len(rep["components"])), tc
    assert 0 <= int(hit) <= int(total)
    for c in rep["components"].values():
        assert len(c["holes"]) <= 2
    print("ok test_real_replay_toggle_summary")


def test_mismatched_world_replay_warns():
    """A replay recorded in a different world than the RIL describes must
    produce the position-alignment warning and zero observed nodes."""
    table = _load(TABLE_1218)
    circuit = pick_circuit(parse_ril(RIL_PATH.read_text()))
    meta, ticks, tl = _timeline(table, circuit, MISMATCH_REPLAY)
    rep = build_report(circuit, tl, ticks)
    assert rep["summary"]["position_alignment_warning"], rep["summary"]
    assert len(rep["summary"]["unobserved_nodes"]) == 6, rep["summary"]
    # untested != exempt: every node's expected edges stay in the denominator
    assert rep["summary"]["toggle_coverage"] == "0/12", rep["summary"]
    print("ok test_mismatched_world_replay_warns")


def main():
    if not TABLE_1218.exists():
        print("SKIP: no 1.21.8 blockdata table")
        return 0
    for name in ("and_gate.ril", "and_gate_replay.zip",
                 "mismatched_world_replay.zip"):
        if not (DATA / name).exists():
            print(f"SKIP: missing fixture tests/data/{name}")
            return 0
    test_real_replay_decodes()
    test_real_replay_all_nodes_observed()
    test_real_replay_expression_case()
    test_real_replay_single_transition_edge()
    test_real_replay_toggle_summary()
    test_mismatched_world_replay_warns()
    print("ok test_real_replays")
    return 0


if __name__ == "__main__":
    sys.exit(main())
