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


def wire(vals, strengths=None, ticks=None, status="observed", sig=None):
    holes = sorted({"True", "False"} - set(vals), key=str)
    missing = bool(holes) or status != "observed"
    comp = {
        "type": "wire", "locs": [[115, 8, 111]], "status": status,
        "missing_coverage": missing,
        "tp_command": "/tp @s 115.5 8.5 111.5" if missing else None,
        "observed_values": vals,
        "value_ticks": {str(t): v for t, v in (ticks or {}).items()},
        "observed_strengths": strengths or [],
        "holes": holes,
    }
    if sig:
        comp["structure_sig"] = sig
        comp["drivers_resolved"] = [
            {"id": "d", "type": "torch", "locs": [[114, 8, 111]], "ss": 0}]
    return comp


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
    ticks = [tick] if covered else []
    return {"id": "order:4", "node": "4", "drivers": ["5", "7"],
            "verdict": "collapsed",
            "classes": [{"id": "C0", "ordering_count": 2,
                         "orderings": [["5", "7"], ["7", "5"]],
                         "exercised_ticks": ticks, "covered": bool(ticks)}],
            "simultaneous_driver_ticks": ticks,
            "events": ([{"tick": tick, "simultaneous_drivers": ["5", "7"],
                         "target_changed_same_tick": True}]
                       if covered else []),
            "covered": covered,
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
            "verdict": "collapsed", "covered": True,
            "classes": [{"id": "C0", "ordering_count": 2,
                         "orderings": [["5", "6"], ["6", "5"]],
                         "exercised_ticks": [4], "covered": True}],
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


def test_merge_expr_quiescent_node():
    """A QUIESCENT target node (unobserved, no type mismatch -- it simply
    never changed state, so it emitted no packets) must not gate
    driver-sampled expression/order evidence: a merged report must never
    score below its sources. Positive drift at the node (type mismatch) or
    unverified drivers still gates."""
    def comp(status="observed", mismatch=None):
        c = wire(["True"], [15], {1: ["True"]}, status=status)
        if mismatch:
            c["block_mismatches"] = mismatch
        return c

    pe = {"id": "expr:2", "node": "2", "inputs": ["4", "7"],
          "cases_expected": EXPECTED_CASES, "cases_hit": EXPECTED_CASES,
          "cases_missing": [], "covered": True,
          "observed_vectors": EXPECTED_CASES, "tp_command": None}
    po = {"id": "order:2", "node": "2", "drivers": ["4", "7"],
          "verdict": "collapsed", "covered": True,
          "classes": [{"id": "C0", "ordering_count": 2,
                       "orderings": [["4", "7"], ["7", "4"]],
                       "exercised_ticks": [4], "covered": True}],
          "simultaneous_driver_ticks": [4],
          "events": [{"tick": 4, "simultaneous_drivers": ["4", "7"],
                      "target_changed_same_tick": True}],
          "tp_command": None, "note": "x"}

    # source A: node 2 AND its drivers quiescent -> no evidence possible
    ra = make_report(replay="A", components={
        "2": comp("unobserved"), "4": comp("unobserved"),
        "7": comp("unobserved")},
        expr=[dict(pe, cases_hit=[], cases_missing=EXPECTED_CASES,
                   covered=False, observed_vectors=[])], order=[])
    # source B: node 2 quiescent but BOTH DRIVERS observed -> sound evidence
    rb = make_report(replay="B", components={
        "2": comp("unobserved"), "4": comp(), "7": comp()},
        expr=[dict(pe)], order=[dict(po)])
    m = merge_reports(ra, rb)
    p = m["expression_cover_points"][0]
    assert p["cases_hit"] == EXPECTED_CASES, p
    assert p["covered"] is True, p  # B's evidence survives the quiescent node
    q = m["update_order_points"][0]
    assert q["covered"] is True and q["events"], q

    # positive drift at the merge node still disqualifies the source
    rb2 = make_report(replay="B", components={
        "2": comp(mismatch={"[115, 8, 111]": "minecraft:lamp"}),
        "4": comp(), "7": comp()}, expr=[dict(pe)], order=[dict(po)])
    m2 = merge_reports(ra, rb2)
    p2 = m2["expression_cover_points"][0]
    assert p2["cases_hit"] == [] and p2["covered"] is False, p2
    q2 = m2["update_order_points"][0]
    assert q2["covered"] is False and q2["events"] == [], q2

    # an unverified (drifted) DRIVER taints the point even with an aligned node
    rb3 = make_report(replay="B", components={
        "2": comp(), "4": comp("unobserved"),
        "7": comp(mismatch={"[116, 8, 112]": "minecraft:lamp"})},
        expr=[dict(pe)], order=[])
    m3 = merge_reports(ra, rb3)
    p3 = m3["expression_cover_points"][0]
    assert p3["cases_hit"] == [] and p3["covered"] is False, p3
    print("ok test_merge_expr_quiescent_node")


def test_merge_chain_lineage():
    """Folding N replays keeps every source in the lineage: meta.sources
    accumulates, updated_from/stale_from carry per-source labels instead of
    flattening into the current fold's wrapper label."""
    ra = make_report(replay="R1", components={"9": wire(["True"], ticks={1: ["True"]})})
    rb = make_report(replay="R2", components={"9": wire(["False"], ticks={2: ["False"]})})
    rc = make_report(replay="R3", components={"9": wire(["True"], ticks={3: ["True"]})})
    m2 = merge_reports(merge_reports(ra, rb), rc)
    assert [s["label"] for s in m2["meta"]["sources"]] == ["R1", "R2", "R3"], \
        m2["meta"]["sources"]
    c9 = m2["components"]["9"]
    assert c9["updated_from"] == ["R1", "R2", "R3"], c9["updated_from"]
    assert set(c9["value_ticks"]) == {"R1:1", "R2:2", "R3:3"}, c9["value_ticks"]
    # a stale third source lands in stale_from under its own label, and the
    # trusted sources' provenance survives
    rc_stale = make_report(replay="R3",
                           components={"9": wire(["True"], ticks={3: ["True"]},
                                                 status="unobserved")})
    m3 = merge_reports(merge_reports(ra, rb), rc_stale)
    c9b = m3["components"]["9"]
    assert c9b["updated_from"] == ["R1", "R2"], c9b["updated_from"]
    assert [s["source"] for s in c9b["stale_from"]] == ["R3"], c9b["stale_from"]
    assert [s["label"] for s in m3["meta"]["sources"]] == ["R1", "R2", "R3"]
    # alignment warnings survive the fold instead of vanishing
    ra_warn = make_report(replay="R1", components={"9": wire(["True"], ticks={1: ["True"]})})
    ra_warn["summary"]["partial_alignment_note"] = "only 6/13 positions match"
    m4 = merge_reports(ra_warn, rb)
    assert m4["summary"].get("partial_alignment_note") == "only 6/13 positions match"
    print("ok test_merge_chain_lineage")


def test_merge_ril_lineage():
    """Lineage stamps: same fingerprint (or absent) -> id-based merge.
    Different fingerprints take the structural cross-design path, which
    requires a structure_sig on every component: unsigned reports cannot be
    verified and are refused (see test_merge_cross_design)."""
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


def test_merge_order_pair_cases():
    """Collapsed order points merge at class granularity: exercised ticks
    union across sources, and one same-tick event with >=2 changed drivers
    exercises the point's single class. An unexercised merge keeps its
    waypoint until some source exercises it."""
    drivers = ["5", "7", "8"]

    def point(changed, tick):
        exercised = len(changed) >= 2
        ticks = [tick] if exercised else []
        return {"id": "order:4", "node": "4", "drivers": drivers,
                "verdict": "collapsed",
                "classes": [{"id": "C0", "ordering_count": 6,
                             "orderings": "all",
                             "exercised_ticks": ticks,
                             "covered": exercised}],
                "covered": exercised,
                "events": ([{"tick": tick,
                             "simultaneous_drivers": changed,
                             "target_changed_same_tick": True}]
                           if exercised else []),
                "simultaneous_driver_ticks": ticks,
                "tp_command": None if exercised else "/tp @s 1.5 2.5 3.5"}

    ra = make_report(replay="A", order=[point(["5", "7"], 3)])
    rb = make_report(replay="B", order=[point(["7", "8"], 5)])
    m = merge_reports(ra, rb)
    op = m["update_order_points"][0]
    assert op["covered"] is True, op
    assert op["classes"][0]["exercised_ticks"] == [3, 5], op
    assert {e["source"] for e in op["events"]} == {"A", "B"}, op
    assert m["summary"]["order_classes_exercised"] == "1/1", m["summary"]
    assert op["tp_command"] is None

    # no same-tick event in either source: the class stays unexercised
    rd = make_report(replay="D", order=[point(["5"], 7)])
    re_ = make_report(replay="E", order=[point(["5"], 8)])
    m2 = merge_reports(rd, re_)
    op2 = m2["update_order_points"][0]
    assert op2["covered"] is False and op2["tp_command"] is not None, op2
    assert m2["summary"]["order_classes_exercised"] == "0/1", m2["summary"]
    print("ok test_merge_order_pair_cases")


def test_merge_cross_design():
    """Cross-revision merges carry coverage STRUCTURALLY, not by id.

    Node ids are per-dump (the same physical torch is %1 in one revision
    and %3 in the next), so components are matched by structure_sig: type,
    positions, and resolved drivers must all be identical for evidence to
    carry over. Same coordinates with different drivers means a rewired
    component -- the old evidence describes a different component and must
    NOT accumulate."""
    ra = make_report(replay="A", ril_sha="a" * 16, components={
        "1": wire(["True"], sig="sig-torch"),    # == new-revision "5"
        "2": wire(["True"], sig="sig-drv1"),     # == new-revision "6"
        "8": wire(["True"], sig="sig-gone"),     # retired in the redesign
    })
    rb = make_report(replay="B", ril_sha="b" * 16, components={
        "5": wire(["False"], sig="sig-torch"),
        "6": wire(["False"], sig="sig-drv1"),
        "7": wire(["False"], sig="sig-new"),     # added in the redesign
    })
    m = merge_reports(ra, rb)
    # structural match carries the old evidence onto the NEW id space
    assert m["components"]["5"]["observed_values"] == ["False", "True"]
    assert m["components"]["6"]["observed_values"] == ["False", "True"]
    assert "1" not in m["components"] and "2" not in m["components"]
    # unmatched old components are retired (audited, zero contribution);
    # b-only components pass through untouched
    assert {r["id"] for r in m["meta"]["retired_components"]} == {"8"}
    assert m["components"]["7"]["observed_values"] == ["False"]
    assert m["meta"]["cross_design"]["id_remap"] == {"1": "5", "2": "6"}
    assert m["meta"]["ril_sha"] == "cross:" + "a" * 16 + "+" + "b" * 16

    # SAME coordinates, DIFFERENT drivers: no carryover
    m2 = merge_reports(
        make_report(replay="A", ril_sha="a" * 16,
                    components={"9": wire(["True", "False"], sig="sig-old")}),
        make_report(replay="C", ril_sha="c" * 16,
                    components={"9": wire(["True"], sig="sig-rewired")}))
    assert m2["components"]["9"]["observed_values"] == ["True"]  # C's own only
    assert [r["id"] for r in m2["meta"]["retired_components"]] == ["9"]

    # unsigned cross-revision reports cannot be verified -> refused
    try:
        merge_reports(make_report(replay="A", ril_sha="a" * 16,
                                  components={"9": wire(["True"])}),
                      make_report(replay="C", ril_sha="c" * 16,
                                  components={"9": wire(["True"],
                                                        sig="sig-rewired")}))
        raise AssertionError("unsigned cross-revision merge must be rejected")
    except ValueError as exc:
        assert "no structural signature" in str(exc), exc

    # chaining: folding a same-revision report into a cross-stamped merged
    # report takes the structural path again and keeps working
    m3 = merge_reports(m, make_report(
        replay="B2", ril_sha="b" * 16,
        components={"5": wire(["True"], sig="sig-torch")}))
    assert m3["components"]["5"]["observed_values"] == ["False", "True"]
    print("ok test_merge_cross_design")


def test_merge_cross_design_points():
    """Cover points follow the structural remap: a point survives only if
    its node AND every driver it references exist in the new design (a
    vector sampled through a block that is no longer a driver describes the
    old wiring), and it is re-keyed into the new id space."""
    def a_expr():
        return [{"id": "expr:1", "node": "1", "inputs": ["2", "3"],
                 "cases_expected": EXPECTED_CASES, "cases_hit": [[0, 1]],
                 "cases_missing": [[0, 0], [1, 0]], "covered": False,
                 "observed_vectors": [[0, 1]], "tp_command": None}]

    def b_expr():
        return [{"id": "expr:5", "node": "5", "inputs": ["6", "7"],
                 "cases_expected": EXPECTED_CASES, "cases_hit": [[1, 0]],
                 "cases_missing": [[0, 0], [0, 1]], "covered": False,
                 "observed_vectors": [[1, 0]], "tp_command": None}]

    ra = make_report(replay="A", ril_sha="a" * 16, components={
        "1": wire(["True"], sig="sig-merge"),
        "2": wire(["True"], sig="sig-d1"),
        "3": wire(["True"], sig="sig-d2"),
    }, expr=a_expr(), order=[{
        "id": "order:1", "node": "1",
        "drivers": {"2": [[777, 9, 257]], "3": [[777, 9, 259]]},
        "verdict": "collapsed", "covered": True,
        "classes": [{"id": "C0", "ordering_count": 2,
                     "orderings": [["2", "3"], ["3", "2"]],
                     "exercised_ticks": [3], "covered": True}],
        "events": [{"tick": 3, "simultaneous_drivers": ["2", "3"],
                    "target_changed_same_tick": True}],
        "simultaneous_driver_ticks": [3], "tp_command": None}])
    rb = make_report(replay="B", ril_sha="b" * 16, components={
        "5": wire(["False"], sig="sig-merge"),
        "6": wire(["False"], sig="sig-d1"),
        "7": wire(["False"], sig="sig-d2"),
    }, expr=b_expr())
    m = merge_reports(ra, rb)
    assert len(m["expression_cover_points"]) == 1
    p = m["expression_cover_points"][0]
    assert p["node"] == "5" and p["id"] == "expr:5"
    assert p["inputs"] == ["6", "7"]
    assert sorted(tuple(v) for v in p["cases_hit"]) == [(0, 1), (1, 0)]
    assert p["covered"] is False  # (0,0) still missing
    assert len(m["update_order_points"]) == 1
    op = m["update_order_points"][0]
    assert op["node"] == "5" and op["id"] == "order:5"
    assert set(op["drivers"]) == {"6", "7"}
    assert op["covered"] is True
    assert all(set(e["simultaneous_drivers"]) <= {"6", "7"}
               for e in op["events"])

    # a point whose driver was retired in the redesign is dropped entirely
    ra2 = make_report(replay="A", ril_sha="a" * 16, components={
        "1": wire(["True"], sig="sig-merge"),
        "2": wire(["True"], sig="sig-d1"),
        "3": wire(["True"], sig="sig-d2-gone"),
    }, expr=a_expr())
    rb2 = make_report(replay="B", ril_sha="b" * 16, components={
        "5": wire(["False"], sig="sig-merge"),
        "6": wire(["False"], sig="sig-d1"),
    })
    m2 = merge_reports(ra2, rb2)
    assert m2["expression_cover_points"] == []
    assert {r["id"] for r in m2["meta"]["retired_components"]} == {"3"}
    print("ok test_merge_cross_design_points")


def test_merge_cross_design_driver_one_hop():
    """Carryover is gated one hop deep: a modification costs the modified
    component AND its first downstream their old coverage, never further.
    A driver rewired internally keeps its type and positions, so its
    downstream's structure_sig is unchanged -- the driver check is what
    catches it (the signature alone cannot see internal rewiring)."""
    def comp(vals, sig, drivers):
        c = wire(vals, sig=sig)
        c["drivers_resolved"] = drivers
        return c

    # chain J(5) -> K(6) -> L(7) in the old design; in the new design J is
    # rewired internally (J'=1), so J's sig changes while K's and L's don't
    ra = make_report(replay="A", ril_sha="a" * 16, components={
        "5": comp(["True"], "sig-J-old",
                  [{"id": "4", "type": "lever", "locs": [[113, 8, 111]],
                    "ss": 0}]),
        "6": comp(["True"], "sig-K",
                  [{"id": "5", "type": "torch", "locs": [[114, 8, 111]],
                    "ss": 15}]),
        "7": comp(["True"], "sig-L",
                  [{"id": "6", "type": "wire", "locs": [[115, 8, 111]],
                    "ss": 15}]),
    })
    rb = make_report(replay="B", ril_sha="b" * 16, components={
        "1": comp(["False"], "sig-J-new",
                  [{"id": "0", "type": "lever", "locs": [[113, 8, 111]],
                    "ss": 0}]),
        "2": comp(["False"], "sig-K",
                  [{"id": "1", "type": "torch", "locs": [[114, 8, 111]],
                    "ss": 15}]),
        "3": comp(["False"], "sig-L",
                  [{"id": "2", "type": "wire", "locs": [[115, 8, 111]],
                    "ss": 15}]),
    })
    m = merge_reports(ra, rb)
    # J is the modified component itself: retired, contributes nothing
    assert {r["id"] for r in m["meta"]["retired_components"]} == {"5"}
    # K is J's first downstream: its driver was modified -> A's evidence
    # does NOT carry over even though K's own signature still matches
    assert m["components"]["2"]["observed_values"] == ["False"]
    # L's driver K is unmodified -> the cascade stops at one hop
    assert m["components"]["3"]["observed_values"] == ["False", "True"]
    # the held-back carryover is audited in meta
    inv = m["meta"]["cross_design"]["driver_invalidated"]
    assert inv == [{"id": "6", "mapped_to": "2", "stale_drivers": ["5"]}], inv
    print("ok test_merge_cross_design_driver_one_hop")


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


def test_report_multi_replay_cli():
    """--replay is repeatable: each replay is scored against the RIL and
    folded into one report with full source lineage; folding the same
    replay twice is idempotent for coverage numbers."""
    from mycelium.cli import main as cli_main
    data = Path(__file__).parent / "data"
    replay = data / "and_gate_replay.zip"
    ril = data / "and_gate.ril"
    table = Path(__file__).parent.parent / "mycelium" / "data" / "blocks_1_21_8.json"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        single, multi = tmp / "single.json", tmp / "multi.json"
        base = ["mycelium", "report", "--ril", str(ril), "--blockdata", str(table)]
        sys.argv = base + ["--replay", str(replay), "--out", str(single)]
        cli_main()
        sys.argv = base + ["--replay", str(replay), "--replay", str(replay),
                           "--out", str(multi)]
        cli_main()
        d1 = json.loads(single.read_text())
        d2 = json.loads(multi.read_text())
        assert "sources" not in d2["meta"] or d1["meta"].get("merged") is not True
        assert d2["meta"]["merged"] is True
        labels = [s["label"] for s in d2["meta"]["sources"]]
        assert len(labels) == 2 and labels[0] != labels[1], labels
        # same replay twice: evidence union is idempotent
        assert d2["summary"]["toggle_coverage"] == d1["summary"]["toggle_coverage"], \
            (d1["summary"]["toggle_coverage"], d2["summary"]["toggle_coverage"])
        assert d2["decode_stats"]["packet_ok"] == 2 * d1["decode_stats"]["packet_ok"]
    print("ok test_report_multi_replay_cli")


def main():
    test_merge_union()
    test_merge_alignment_gating()
    test_merge_expr_quiescent_node()
    test_merge_chain_lineage()
    test_merge_ril_lineage()
    test_merge_cli()
    test_report_multi_replay_cli()
    return 0


if __name__ == "__main__":
    sys.exit(main())
