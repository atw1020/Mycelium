"""Tests for report merging (union of coverage evidence)."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.merge import merge_reports


def make_report(circuit="and_gate", replay=None, components=None, expr=None,
                cmp_pts=None, order=None, total_ticks=7, ril_sha=None):
    comps = components or {}
    return {
        "meta": {"tool": "mycelium-mvp", "circuit": circuit, "backend": "redpiler",
                 "total_ticks": total_ticks, "nodes": len(comps),
                 **({"replay": {"name": replay}} if replay else {}),
                 **({"ril_sha": ril_sha} if ril_sha else {})},
        "decode_stats": {"packet_ok": 3, "packet_failures": 0,
                         "unknown_block_states": 0, "block_entity_data_events": 0},
        "summary": {"nodes_observed": f"0/{len(comps)}"},
        "components": comps,
        "expression_cover_points": expr or [],
        "update_order_points": order or [],
        "comparator_cover_points": cmp_pts or [],
    }


def wire(vals, strengths=None, ticks=None, status="observed"):
    holes = sorted({"True", "False"} - set(vals), key=str)
    missing = bool(holes) or status != "observed"
    return {
        "type": "wire", "locs": [[115, 8, 111]], "status": status,
        "missing_coverage": missing,
        "tp_command": "/tp @s 115.5 8.5 111.5" if missing else None,
        "observed_values": vals,
        "value_ticks": {str(t): v for t, v in (ticks or {}).items()},
        "observed_strengths": strengths or [],
        "holes": holes,
    }


def expr_point(hit, miss, expected):
    return {"id": "expr:4", "node": "4", "inputs": ["5", "7"],
            "cases_expected": expected, "cases_hit": hit, "cases_missing": miss,
            "covered": not miss, "observed_vectors": hit,
            "tp_command": "/tp @s 116.5 8.5 111.5"}


def cmp_point(observed, covered):
    return {"id": "cmp:7:a_eq_b", "node": "7", "condition": "a_eq_b",
            "mode": "compare", "observed": observed, "covered": covered,
            "tp_command": "/tp @s 201.5 8.5 102.5"}


def order_point(tick, covered=True):
    return {"id": "order:4", "node": "4", "drivers": ["5", "7"],
            "possible_orders": 2,
            "simultaneous_driver_ticks": [tick] if covered else [],
            "events": ([{"tick": tick, "simultaneous_drivers": ["5", "7"],
                         "target_changed_same_tick": True, "changed_orders": 2}]
                       if covered else []),
            "covered": covered, "order": "intra-tick-unknown" if covered else None,
            "tp_command": None if covered else "/tp @s 116.5 8.5 111.5",
            "note": "x"}


EXPECTED_CASES = [[0, 0], [0, 1], [1, 0]]


def test_merge_union():
    # toggle: A saw only on, B saw only off -> merged has no holes
    ra = make_report(replay="replayA",
                     components={"9": wire(["True"], [15], {3: ["True"]})})
    rb = make_report(replay="replayB",
                     components={"9": wire(["False"], [0], {2: ["False"]})})
    m = merge_reports(ra, rb)
    c9 = m["components"]["9"]
    assert c9["observed_values"] == ["False", "True"], c9["observed_values"]
    assert c9["holes"] == [], c9["holes"]
    assert c9["missing_coverage"] is False
    # tp is unconditional now: a debugging aid even when fully covered
    assert c9["tp_command"] == "/tp @s 115.5 8.5 111.5"
    assert c9["observed_strengths"] == [0, 15]
    assert sorted(c9["value_ticks"]) == ["replayA:3", "replayB:2"], c9["value_ticks"]
    assert m["meta"]["merged"] is True
    assert [s["label"] for s in m["meta"]["sources"]] == ["replayA", "replayB"]
    assert m["decode_stats"]["packet_ok"] == 6
    assert m["summary"]["toggle_holes_total"] == 0

    # expression cases union: A hit (0,0),(0,1); B hit (0,0),(1,0) -> all covered
    ra = make_report(replay="A",
                     expr=[expr_point([[0, 0], [0, 1]], [[1, 0]], EXPECTED_CASES)])
    rb = make_report(replay="B",
                     expr=[expr_point([[0, 0], [1, 0]], [], EXPECTED_CASES)])
    m = merge_reports(ra, rb)
    p = m["expression_cover_points"][0]
    assert p["cases_hit"] == EXPECTED_CASES, p["cases_hit"]
    assert p["cases_missing"] == []
    assert p["covered"] is True
    assert m["summary"]["expression_points_covered"] == "1/1"
    assert m["summary"]["expression_cases_hit"] == "3/3"

    # comparator outcomes union: eq + neq -> a_eq_b covered
    ra = make_report(replay="A", cmp_pts=[cmp_point(["eq"], False)])
    rb = make_report(replay="B", cmp_pts=[cmp_point(["neq"], False)])
    m = merge_reports(ra, rb)
    assert m["comparator_cover_points"][0]["observed"] == ["eq", "neq"]
    assert m["comparator_cover_points"][0]["covered"] is True
    assert m["summary"]["comparator_points_covered"] == "1/1"

    # order points: one point per node; events from both replays union onto
    # it (same tick in two replays must not collide)
    ra = make_report(replay="A", order=[order_point(6)])
    rb = make_report(replay="B", order=[order_point(6)])
    m = merge_reports(ra, rb)
    ids = [p["id"] for p in m["update_order_points"]]
    assert ids == ["order:4"], ids
    op = m["update_order_points"][0]
    assert [(e["source"], e["tick"]) for e in op["events"]] == [("A", 6), ("B", 6)]
    assert op["covered"] is True
    assert m["summary"]["update_order_points"] == "1/1"

    # merging an already-merged report unions events, keeps existing sources
    rc = make_report(replay="C", order=[order_point(1)])
    m2 = merge_reports(m, rc)
    ids2 = [p["id"] for p in m2["update_order_points"]]
    assert ids2 == ["order:4"], ids2
    assert [(e["source"], e["tick"]) for e in m2["update_order_points"][0]["events"]] == \
        [("A", 6), ("B", 6), ("C", 1)]

    # unexercised order-sensitive nodes merge to covered=False with a tp
    rd = make_report(replay="D", order=[order_point(0, covered=False)])
    re_ = make_report(replay="E", order=[order_point(0, covered=False)])
    m3 = merge_reports(rd, re_)
    assert m3["update_order_points"][0]["covered"] is False
    assert m3["update_order_points"][0]["tp_command"] == "/tp @s 116.5 8.5 111.5"
    assert m3["summary"]["update_order_points"] == "0/1"

    # different circuits are rejected
    try:
        merge_reports(make_report(circuit="x"), make_report(circuit="y"))
        raise AssertionError("expected ValueError for circuit mismatch")
    except ValueError:
        pass

    # legacy per-driver expression reports are rejected with a clear message
    legacy = make_report(expr=[{"id": "expr:4<-7", "target": "4", "driver": "7",
                                "covered": True}])
    try:
        merge_reports(legacy, make_report())
        raise AssertionError("expected ValueError for legacy expression format")
    except ValueError:
        pass
    print("ok test_merge_union")


def test_merge_alignment_gating():
    """A source whose build drifted at a component updates NOTHING there.

    Regression-suite scenario: two replays of mostly-but-not-entirely the
    same build. Components still aligned with the RIL accumulate evidence;
    components that moved / were replaced / saw no events keep their prior
    coverage untouched and are listed in stale_from."""
    # -- type mismatch: B's build has a different block at the RIL position
    ca = wire(["True"], [15], {3: ["True"]})
    ca["edges_expected"] = [[False, True], [True, False]]
    ca["edges_hit"] = [[False, True]]
    cb = wire(["False"], [0], {2: ["False"]})
    cb["block_mismatches"] = {"[115, 8, 111]": "minecraft:lamp"}
    ra = make_report(replay="replayA", components={"9": ca})
    rb = make_report(replay="driftedB", components={"9": cb})
    m = merge_reports(ra, rb)
    c9 = m["components"]["9"]
    assert c9["observed_values"] == ["True"], c9          # B not credited
    assert c9["value_ticks"] == {"replayA:3": ["True"]}
    assert c9["observed_strengths"] == [15]
    assert c9["updated_from"] == ["replayA"]
    assert c9["stale_from"] == [{"source": "driftedB", "reason": "type_mismatch"}]
    assert c9["holes"] == ["False"], c9                    # still a hole
    assert c9["edges_hit"] == [[False, True]]
    assert c9["edge_holes"] == [[True, False]]
    assert c9["missing_coverage"] is True
    assert m["summary"]["toggle_coverage"] == "1/2", m["summary"]

    # -- no events: B's component moved away (unobserved) -> same gating
    cu = wire(["False"], [0], {}, status="unobserved")
    rb2 = make_report(replay="movedB", components={"9": cu})
    m2 = merge_reports(ra, rb2)
    c9 = m2["components"]["9"]
    assert c9["observed_values"] == ["True"]
    assert c9["stale_from"] == [{"source": "movedB", "reason": "no_events"}]
    assert c9["edges_hit"] == [[False, True]]

    # -- expression evidence is gated by the same rule: B's hit on an
    # untrusted node is dropped, the question (expected cases) survives
    pe_a = {"id": "expr:9", "node": "9", "inputs": ["5", "6"],
            "cases_expected": EXPECTED_CASES, "cases_hit": [[0, 0]],
            "cases_missing": [[0, 1], [1, 0]], "covered": False,
            "observed_vectors": [[0, 0]], "tp_command": "/tp @s 1.5 1.5 1.5"}
    pe_b = {"id": "expr:9", "node": "9", "inputs": ["5", "6"],
            "cases_expected": EXPECTED_CASES, "cases_hit": [[0, 1]],
            "cases_missing": [[0, 0], [1, 0]], "covered": False,
            "observed_vectors": [[0, 1]], "tp_command": "/tp @s 1.5 1.5 1.5"}
    ra3 = make_report(replay="replayA", components={"9": ca}, expr=[pe_a])
    rb3 = make_report(replay="driftedB", components={"9": cb}, expr=[pe_b])
    m3 = merge_reports(ra3, rb3)
    p = m3["expression_cover_points"][0]
    assert p["cases_hit"] == [[0, 0]], p                  # only A's evidence
    assert p["covered"] is False
    assert p["cases_expected"] == EXPECTED_CASES          # question survives

    # -- order events are gated too: a covered point in a drifted source
    # cannot mark the merged point covered
    po_b = {"id": "order:9", "node": "9", "drivers": ["5", "6"],
            "possible_orders": 2, "covered": True, "order": "intra-tick-unknown",
            "simultaneous_driver_ticks": [4],
            "events": [{"tick": 4, "simultaneous_drivers": ["5", "6"],
                        "target_changed_same_tick": True}],
            "tp_command": None, "note": "x"}
    ra4 = make_report(replay="replayA", components={"9": ca}, order=[])
    rb4 = make_report(replay="driftedB", components={"9": cb}, order=[po_b])
    m4 = merge_reports(ra4, rb4)
    q = m4["update_order_points"][0]
    assert q["covered"] is False and q["events"] == [], q

    # -- both sources aligned -> evidence unions as before, nothing stale
    cb_ok = wire(["False"], [0], {2: ["False"]})
    cb_ok["edges_hit"] = [[True, False]]
    m5 = merge_reports(ra, make_report(replay="replayB", components={"9": cb_ok}))
    c9 = m5["components"]["9"]
    assert c9["updated_from"] == ["replayA", "replayB"]
    assert c9["stale_from"] == []
    assert c9["edges_hit"] == [[False, True], [True, False]]
    assert c9["edge_holes"] == []
    assert c9["holes"] == []
    assert m5["summary"]["toggle_coverage"] == "2/2"
    print("ok test_merge_alignment_gating")


def test_merge_toggle_edges_and_tp():
    """Toggle-edge union, per-edge provenance, and unconditional tp in merged
    reports: hits union across trusted sources with label-prefixed ticks;
    drifted sources contribute nothing; tp_command survives regardless of
    coverage."""
    def edge_wire(vals, hits, detail, ticks):
        c = wire(vals, ticks=ticks)
        c["edges_expected"] = [[False, True], [True, False]]
        c["edges_hit"] = hits
        c["edges_hit_detail"] = detail
        return c

    ra = make_report(replay="A", components={"9": edge_wire(
        ["False", "True"], [[True, False]],
        [{"edge": [True, False], "ticks": [6]}], {-1: ["True"], 6: ["False"]})})
    rb = make_report(replay="B", components={"9": edge_wire(
        ["False", "True"], [[False, True]],
        [{"edge": [False, True], "ticks": [9]}], {9: ["True"]})})
    m = merge_reports(ra, rb)
    c9 = m["components"]["9"]
    # disjoint hits union; provenance keeps which replay proved which edge
    assert c9["edges_hit"] == [[False, True], [True, False]], c9["edges_hit"]
    detail = {tuple(d["edge"]): d["ticks"] for d in c9["edges_hit_detail"]}
    assert detail[(True, False)] == ["A:6"], detail
    assert detail[(False, True)] == ["B:9"], detail
    assert set(c9["value_ticks"]) == {"A:-1", "A:6", "B:9"}
    # tp is unconditional in merged reports too
    assert c9["tp_command"] == "/tp @s 115.5 8.5 111.5", c9["tp_command"]
    # a drifted (unobserved) source contributes no edge evidence or provenance
    rb_stale = make_report(replay="B", components={"9": edge_wire(
        ["False"], [], [], {5: ["False"]})})
    rb_stale["components"]["9"]["status"] = "unobserved"
    m2 = merge_reports(ra, rb_stale)
    c9b = m2["components"]["9"]
    assert c9b["edges_hit"] == [[True, False]], c9b["edges_hit"]
    assert [d["ticks"] for d in c9b["edges_hit_detail"]] == [["A:6"]]
    assert c9b["stale_from"][0]["source"] == "B"
    assert c9b["tp_command"] == "/tp @s 115.5 8.5 111.5"
    print("ok test_merge_toggle_edges_and_tp")


def test_merge_ril_lineage():
    """Merges refuse to cross RIL revisions: MCHPRS names every dump
    'redpiler_dump', so the RIL fingerprint is the only reliable design
    identity. Same fingerprint (or absent) -> merge proceeds."""
    ra = make_report(replay="A", components={"9": wire(["True"])},
                     ril_sha="a" * 16)
    rb_same = make_report(replay="B", components={"9": wire(["False"])},
                          ril_sha="a" * 16)
    rb_redesign = make_report(replay="B", components={"9": wire(["False"])},
                              ril_sha="b" * 16)
    m = merge_reports(ra, rb_same)
    assert m["components"]["9"]["observed_values"] == ["False", "True"]
    # the merged report must keep the lineage stamp, or a later merge of it
    # would silently skip the guard (regression: stamp was dropped once)
    assert m["meta"]["ril_sha"] == "a" * 16
    try:
        merge_reports(ra, rb_redesign)
        raise AssertionError("cross-revision merge must be rejected")
    except ValueError as exc:
        assert "different RIL revisions" in str(exc), exc
    # and the guard must still fire one generation later, on the merged output
    try:
        merge_reports(m, rb_redesign)
        raise AssertionError("merged-report cross-revision merge must be rejected")
    except ValueError as exc:
        assert "different RIL revisions" in str(exc), exc
    # a one-sided stamp is inherited so the next merge stays checkable
    rb_unstamped = make_report(replay="B", components={"9": wire(["False"])})
    m2 = merge_reports(make_report(replay="A", components={"9": wire(["True"])},
                                   ril_sha="a" * 16), rb_unstamped)
    assert m2["meta"]["ril_sha"] == "a" * 16
    # unstamped reports (legacy/hand-written) skip the check
    merge_reports(make_report(replay="A", components={"9": wire(["True"])}),
                  rb_redesign)
    print("ok test_merge_ril_lineage")


def test_merge_cli():
    from mycelium.cli import main as cli_main
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        ra = make_report(replay="replayA",
                         components={"9": wire(["True"], [15], {3: ["True"]})})
        rb = make_report(replay="replayB",
                         components={"9": wire(["False"], [0], {2: ["False"]})})
        pa, pb, out = tmp / "a.json", tmp / "b.json", tmp / "merged.json"
        pa.write_text(json.dumps(ra))
        pb.write_text(json.dumps(rb))
        sys.argv = ["mycelium", "merge", str(pa), str(pb), "--out", str(out)]
        cli_main()
        data = json.loads(out.read_text())
        assert data["meta"]["merged"] is True
        assert data["components"]["9"]["holes"] == []
        assert data["components"]["9"]["observed_values"] == ["False", "True"]
    print("ok test_merge_cli")


def main():
    test_merge_union()
    test_merge_alignment_gating()
    test_merge_ril_lineage()
    test_merge_cli()
    return 0


if __name__ == "__main__":
    sys.exit(main())
