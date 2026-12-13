"""Coverage waivers: documented, justified exclusions from coverage
obligations.

A waiver states that a specific coverage item -- a toggle edge, an
expression input-case vector, an order equivalence class, a comparator
condition -- does not need to be exercised, WITH a mandatory reason. Waived
items leave the obligation (they leave `holes` /
`cases_missing`), are listed separately as `waived*` fields for audit, and
are subtracted from summary denominators: the ratio answers "how much of
what remains to be tested have I tested?", never silently forgiving a hole.

Targeting is structural, mirroring cross-design merges: a waiver names a
component by node id -- optionally validated against its structure_sig, so
a rewired/moved component REFUSES the waiver instead of silently
misapplying it -- and/or by exact positions (id-independent, survives
re-dumps that renumber nodes).

File format:
    {"waivers": [
      {"reason": "...",                    # REQUIRED, non-empty
       "target": {"node": "1"}             # node id and/or locs, type,
                                        #   optional structure_sig
       "what": "order",                  # toggle|expression|order|
                                        #   comparator|all (required)
       "items": "all"}                    # "all" or explicit item list
       # optional: "id", "author", "date"
    ]}
"""
import json
from pathlib import Path

WHAT_KINDS = ("toggle", "expression", "order", "comparator", "all")


def load_waivers(path):
    """Parse and validate a waiver file. Every waiver must carry a reason:
    an unjustified exclusion is not a waiver, it is a silent coverage hole."""
    data = json.loads(Path(path).read_text())
    entries = data.get("waivers")
    if not isinstance(entries, list):
        raise ValueError(f"{path}: waiver file must contain a 'waivers' list")
    out = []
    for i, w in enumerate(entries):
        if not isinstance(w, dict):
            raise ValueError(f"{path}: waiver #{i} is not an object")
        reason = w.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(
                f"{path}: waiver #{i} ({w.get('id') or 'no id'}) has no "
                "'reason' -- waivers must be justified")
        target = w.get("target")
        if not isinstance(target, dict) or not (
                target.get("node") is not None or target.get("locs")):
            raise ValueError(
                f"{path}: waiver #{i} target must name 'node' and/or 'locs'")
        what = w.get("what")
        if what not in WHAT_KINDS:
            raise ValueError(
                f"{path}: waiver #{i} 'what' must be one of {WHAT_KINDS}, "
                f"got {what!r}")
        items = w.get("items")
        if items != "all" and (not isinstance(items, list) or not items):
            raise ValueError(
                f"{path}: waiver #{i} 'items' must be \"all\" or a non-empty "
                "list")
        out.append(w)
    return out


def _resolve_target(comp_cov, target):
    """Find the component a waiver targets. Returns (comp, node_id, why).

    why is a non-None string when the waiver cannot be applied: unknown id,
    stale structure_sig (component rewired/moved since the waiver was
    written), or positions that match nothing."""
    node = target.get("node")
    locs = target.get("locs")
    sig = target.get("structure_sig")
    ttype = target.get("type")
    if node is not None:
        comp = comp_cov.get(str(node))
        if comp is None:
            return None, None, f"no component %{node} in the report"
        if sig and comp.get("structure_sig") != sig:
            return None, str(node), (
                f"structure_sig mismatch on %{node}: the component was "
                "rewired or moved since this waiver was written -- NOT "
                "applied (re-validate the waiver against the current RIL)")
        if locs:
            have = sorted(tuple(l) for l in comp.get("locs") or [])
            want = sorted(tuple(l) for l in locs)
            if have != want:
                return None, str(node), (
                    f"waiver locs {locs} do not match %{node}'s positions")
        return comp, str(node), None
    want = sorted(tuple(l) for l in locs)
    for n, c in comp_cov.items():
        if (sorted(tuple(l) for l in c.get("locs") or []) == want
                and (ttype is None or c.get("type") == ttype)):
            return c, n, None
    return None, None, f"no component at positions {locs}"


def _waive_toggle(comp, items, node, warnings):
    expected = {tuple(e) for e in comp.get("edges_expected") or []}
    waived = list(comp.get("waived_edges") or [])
    seen = {tuple(e) for e in waived}
    todo = ([list(e) for e in sorted(expected, key=str)] if items == "all"
            else items)
    added = 0
    for e in todo:
        te = tuple(e)
        if items != "all" and te not in expected:
            warnings.append(
                f"waiver for %{node}: toggle edge {list(te)} is not an "
                "expected edge; ignored")
            continue
        if te not in seen:
            waived.append(list(te))
            seen.add(te)
            added += 1
    if added:
        comp["waived_edges"] = sorted(waived, key=str)
        hits = {tuple(e) for e in comp.get("edges_hit") or []}
        comp["holes"] = [list(e) for e in
                         sorted(expected - hits - seen, key=str)]
        comp["missing_coverage"] = bool(comp.get("locs")) and (
            bool(comp["holes"]) or comp.get("status") != "observed")
    return added


def _waive_point_cases(pt, items, node, what, warnings):
    """Waiver logic for the expression case space: items are case vectors."""
    expected = [list(v) for v in pt.get("cases_expected") or []]
    waived = list(pt.get("waived_cases") or [])
    seen = {tuple(v) for v in waived}
    expected_set = {tuple(v) for v in expected}
    todo = expected if items == "all" else items
    added = 0
    for v in todo:
        tv = tuple(v)
        if items != "all" and tv not in expected_set:
            warnings.append(
                f"waiver for %{node} ({what}): case {list(tv)} is not an "
                "expected case; ignored")
            continue
        if tv not in seen:
            waived.append(list(tv))
            seen.add(tv)
            added += 1
    if added:
        pt["waived_cases"] = waived
        _recompute_case_point(pt, seen)
    return added


def _recompute_case_point(pt, waived_set):
    hits = {tuple(v) for v in pt.get("cases_hit") or []}
    required = [v for v in (pt.get("cases_expected") or [])
                if tuple(v) not in waived_set]
    pt["cases_missing"] = [list(v) for v in required
                           if tuple(v) not in hits]
    pt["covered"] = bool(required) and not pt["cases_missing"]
    pt["waived"] = not required
    if pt["covered"] or pt["waived"]:
        pt["tp_command"] = None


def _recompute_order_point(pt):
    """Recompute an order point's covered/waived from its classes and
    waived_classes. Undetermined points (classes pending enumeration) are
    never auto-covered and never auto-waived."""
    wset = set(pt.get("waived_classes") or [])
    classes = pt.get("classes") or []
    for c in classes:
        c["waived"] = c["id"] in wset
    if not classes:
        pt["covered"] = False
        return
    required = [c for c in classes if c["id"] not in wset]
    pt["covered"] = bool(required) and all(c.get("covered") for c in required)
    pt["waived"] = not required
    if pt["covered"] or pt["waived"]:
        pt["tp_command"] = None


def _waive_order_classes(pt, items, node, wid, warnings):
    """Order waivers name equivalence classes (or 'all'). Undetermined
    points (classes pending enumeration) can be waived as a whole -- the
    waiver retires the node's order obligation until class enumeration
    lands; flagged in warnings for audit."""
    classes = pt.get("classes") or []
    ids = [c["id"] for c in classes]
    if not classes:
        if items != "all":
            warnings.append(
                f"waiver {wid}: order point for %{node} has no classes yet; "
                "only 'all' can waive it")
            return 0
        if pt.get("waived"):
            return 0
        pt["waived"] = True
        pt["waived_classes"] = ["*"]
        pt["covered"] = False
        pt["tp_command"] = None
        warnings.append(
            f"waiver {wid}: order point for %{node} is undetermined "
            "(classes pending enumeration); waived as a whole")
        return 1
    waived = list(pt.get("waived_classes") or [])
    seen = set(waived)
    todo = ids if items == "all" else items
    added = 0
    for cid in todo:
        if cid not in ids:
            warnings.append(
                f"waiver {wid}: class {cid!r} is not an order class of "
                f"%{node} (classes: {ids}); ignored")
            continue
        if cid not in seen:
            waived.append(cid)
            seen.add(cid)
            added += 1
    if added:
        pt["waived_classes"] = sorted(waived)
        _recompute_order_point(pt)
    return added


def apply_waivers(comp_cov, expr_points, order_points, cmp_points, waivers):
    """Apply loaded waivers to a report's components and cover points.

    Mutates the structures in place (waived* fields, recomputed holes /
    cases_missing / covered / missing_coverage / tp_command) and returns an
    audit record: {"applied": [...], "unmatched": [...], "warnings": [...]}.
    """
    applied, unmatched, warnings = [], [], []
    expr_by_node = {p.get("node"): p for p in expr_points}
    order_by_node = {p.get("node"): p for p in order_points}
    cmp_by_node = {p.get("node"): p for p in cmp_points}
    for w in waivers:
        wid = w.get("id") or "(no id)"
        target = w["target"]
        comp, node, why = _resolve_target(comp_cov, target)
        if comp is None:
            unmatched.append({"waiver": wid, "reason": w["reason"],
                              "target": target, "why": why})
            warnings.append(f"waiver {wid} not applied: {why}")
            continue
        what, items = w["what"], w["items"]
        rec = {"id": w.get("id"), "node": node, "what": what,
               "items": items if items == "all" else [list(i) if isinstance(i, list) else i for i in items],
               "reason": w["reason"]}
        for opt in ("author", "date"):
            if w.get(opt):
                rec[opt] = w[opt]
        kinds = WHAT_KINDS[:-1] if what == "all" else (what,)
        touched = False
        for kind in kinds:
            if kind == "toggle":
                if _waive_toggle(comp, items, node, warnings):
                    touched = True
            elif kind == "expression":
                pt = expr_by_node.get(node)
                if pt is None:
                    warnings.append(
                        f"waiver {wid}: no expression point for %{node}; "
                        "nothing to waive")
                    continue
                if _waive_point_cases(pt, items, node, kind, warnings):
                    touched = True
            elif kind == "order":
                pt = order_by_node.get(node)
                if pt is None:
                    warnings.append(
                        f"waiver {wid}: no order point for %{node}; "
                        "nothing to waive")
                    continue
                if _waive_order_classes(pt, items, node, wid, warnings):
                    touched = True
            elif kind == "comparator":
                pt = cmp_by_node.get(node)
                if pt is None:
                    warnings.append(
                        f"waiver {wid}: no comparator point for %{node}; "
                        "nothing to waive")
                    continue
                before = len(pt.get("waived_conditions") or [])
                _waive_cmp_point(pt, items, node, wid, warnings)
                if len(pt.get("waived_conditions") or []) > before:
                    touched = True
        if touched:
            applied.append(rec)
    return {"applied": applied, "unmatched": unmatched, "warnings": warnings}


def _waive_cmp_point(pt, items, node, wid, warnings):
    cond = pt.get("condition")
    waived = pt.setdefault("waived_conditions", [])
    if items != "all" and cond not in items:
        warnings.append(
            f"waiver {wid}: condition {cond!r} is not this comparator "
            "point's condition; ignored")
        return
    if cond in waived:
        return
    waived.append(cond)
    pt["waived"] = True
    pt["covered"] = False
    pt["tp_command"] = None
