"""Merge Mycelium coverage reports.

All coverage predicates are monotonic: observed sets only grow across
replays. Merging two reports for the same circuit is therefore a union of
evidence (observed values/strengths, hit toggle edges, expression-case
hits, comparator outcomes) followed by recomputation of the derived fields
(holes, missing cases, covered flags, summary). Tick numbers are per-replay,
so tick-keyed provenance (value_ticks, update-order points) is namespaced by
a source label -- replay A tick 6 and replay B tick 6 are different
observations.

Merging is ALIGNMENT-GATED per component: builds drift across regressions,
so a source only updates a component when its packet stream verified that
component at its RIL position (status "observed", no block-type divergence).
Drifted sources are recorded in the component's stale_from list and change
nothing -- they can neither add evidence nor erase previously merged
coverage. The same gate applies to expression/comparator/order points via
their node.
"""
import json

from .coverage import TYPE_TO_BLOCK, tp_command

# ORE comparator condition outcomes; keep in sync with
# coverage.build_comparator_points.
COMP_CONDITIONS = {
    "a_eq_b": {"eq", "neq"},
    "a_gt_b": {"gt", "lte"},
    "a_zero": {"zero", "nonzero"},
    "b_zero": {"zero", "nonzero"},
}

_STATUS_RANK = {"observed": 2, "unobserved": 1, "no_loc": 0}


def sanitize_label(text):
    """Filesystem/chat-safe label for a replay source."""
    out = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in str(text))
    return out or "r"


def source_label(report, fallback="r"):
    """Best available label for a report: its replay name, else fallback."""
    meta = report.get("meta") or {}
    replay = meta.get("replay")
    if isinstance(replay, dict) and replay.get("name"):
        return replay["name"]
    return fallback


def _has_universe(ctype):
    # mirrors build_report: a binary universe exists when the RIL type maps
    # to a tracked block
    return TYPE_TO_BLOCK.get(ctype) is not None


def _source_trust(comp):
    """Is this source's evidence for a component trustworthy?

    Coverage evidence for a component is only valid if that replay's packet
    stream actually verified the component AT the RIL position: the status
    must be "observed" and no block-type divergence may be flagged there.
    Builds drift across regressions -- a component that moved, was removed,
    or had a different block placed at its position contributes NOTHING to
    merged coverage, because its events describe a different build. Sources
    without a status field (hand-written reports) are trusted: there is
    nothing to contradict them."""
    if not isinstance(comp, dict):
        return False, "absent"
    if comp.get("block_mismatches"):
        return False, "type_mismatch"
    status = comp.get("status")
    if status == "unobserved":
        return False, "no_events"
    if status == "no_loc":
        return False, "no_loc"
    return True, None


# evidence keys blanked out for points whose node is untrusted in a source
_EVIDENCE_KEYS = ("cases_hit", "observed_vectors", "observed", "events",
                  "simultaneous_driver_ticks")


def _gated_points(points, trust_fn):
    """Blank out evidence from points that are unsound in that source.

    The point's QUESTION survives (expected cases, drivers, tp command) so
    the merged report still lists what remains to be tested, but a replay
    whose build contradicts the point's evidence positions cannot credit
    any coverage there."""
    out = []
    for p in points:
        if trust_fn(p):
            out.append(p)
            continue
        q = dict(p)
        for k in _EVIDENCE_KEYS:
            if k in q:
                q[k] = []
        if "classes" in q:
            # order-point evidence lives in the classes (exercised ticks)
            q["classes"] = [dict(c, exercised_ticks=[], covered=False)
                            for c in q["classes"]]
        q["covered"] = False
        out.append(q)
    return out


def _point_alignment(comps, point, drivers_key):
    """Is this point's evidence sound in a source with component map `comps`?

    Expression/order evidence is sampled at the DRIVERS' positions, and the
    target node may be QUIESCENT: a node that never changed state emits no
    packets, so "unobserved" there is NOT build drift. Gating these points
    on the node's own trust silently discarded coverage the single report
    had -- a merged report must never score below its sources. The node
    only disqualifies a source on POSITIVE divergence: a block-type mismatch
    or a missing Loc contradicts the RIL's claim about the merge point.

    Drivers must be verified in the source: a drifted driver taints every
    vector/order event sampled through it. Requiring verification costs
    nothing for quiescent drivers -- _value_at can only produce values from
    observed transitions or first-seen baselines, so a source with an
    unobserved driver samples no vectors for the point anyway (its hits are
    necessarily empty). Drivers absent from the map (hand-written/minimal
    reports) are assumed aligned, mirroring _source_trust's leniency.

    drivers_key None (comparator points) keeps the conservative node-level
    check: comparator outcomes are sampled from input/side-input strengths,
    but the point does not record which drivers, so the node itself must be
    verified observed."""
    node = point.get("node")
    ncomp = comps.get(node)
    if not isinstance(ncomp, dict):
        return True  # node absent from the source: lenient default
    if drivers_key is None:
        return _source_trust(ncomp)[0]
    if ncomp.get("block_mismatches") or ncomp.get("status") == "no_loc":
        return False
    for d in point.get(drivers_key) or []:
        dcomp = comps.get(d)
        if dcomp is not None and not _source_trust(dcomp)[0]:
            return False
    return True


def _merge_components(comp_a, comp_b, la, lb):
    """Merge two reports' component maps, gated by per-source alignment.

    Only a source whose stream VERIFIED the component at its RIL position
    (status "observed", no type divergence) contributes evidence: observed
    values, value ticks, strengths, hit edges. A drifted source (component
    moved/removed/replaced) is recorded in stale_from and changes nothing,
    so previously merged coverage survives build churn instead of being
    diluted or erased. Expected edges are the circuit's question, not
    evidence: they are unioned from both sources."""
    out = {}
    names = list(comp_a) + [n for n in comp_b if n not in comp_a]
    for name in names:
        a, b = comp_a.get(name), comp_b.get(name)
        if a is None or b is None:
            out[name] = dict(a if b is None else b)
            continue
        ctype = a.get("type") or b.get("type")
        locs = a.get("locs") or b.get("locs") or []
        sides = ((la, a), (lb, b))
        trust = {label: _source_trust(side) for label, side in sides}
        ok_sides = [(label, side) for label, side in sides if trust[label][0]]

        sa = a.get("status", "no_loc")
        sb = b.get("status", "no_loc")
        status = sa if _STATUS_RANK.get(sa, 0) >= _STATUS_RANK.get(sb, 0) else sb

        observed = set()
        strengths = set()
        has_strengths = False
        value_ticks = {}
        for label, side in ok_sides:
            observed |= set(side.get("observed_values") or [])
            if "observed_strengths" in side:
                has_strengths = True
                strengths |= set(side.get("observed_strengths") or [])
            for t, vals in (side.get("value_ticks") or {}).items():
                key = t if ":" in str(t) else f"{label}:{t}"
                value_ticks[key] = vals

        expected_edges = set()
        for _label, side in sides:
            for e in side.get("edges_expected") or []:
                expected_edges.add(tuple(e))
        hit_edges = set()
        for _label, side in ok_sides:
            for e in side.get("edges_hit") or []:
                hit_edges.add(tuple(e))
        # waived edges (documented exclusions) leave the obligation: they
        # union across sources and are subtracted from edge_holes
        waived_edges, seen_waived = [], set()
        for _label, side in sides:
            for e in side.get("waived_edges") or []:
                te = tuple(e)
                if te not in seen_waived:
                    seen_waived.add(te)
                    waived_edges.append(list(e))
        edge_holes = expected_edges - hit_edges - seen_waived
        # per-edge provenance survives the merge: ticks are label-prefixed
        # (same convention as value_ticks) so "which tick proved this edge"
        # stays auditable against the originating replay
        detail = {}
        for _label, side in ok_sides:
            for d in side.get("edges_hit_detail") or []:
                e = tuple(d.get("edge") or ())
                ticks = detail.setdefault(e, [])
                for t in d.get("ticks") or []:
                    tk = t if ":" in str(t) else f"{_label}:{t}"
                    if tk not in ticks:
                        ticks.append(tk)

        # lineage carry-forward: an already-merged side keeps the source
        # labels that earned its evidence; the current fold's label applies
        # only to unmerged sides (folding N replays must not flatten the
        # provenance of the first N-1 into one wrapper label)
        updated = []
        for label, side in ok_sides:
            for x in (side.get("updated_from") or [label]):
                if x not in updated:
                    updated.append(x)
        stale, stale_seen = [], set()
        for label, side in sides:
            entries = side.get("stale_from")
            if entries:
                for x in entries:
                    src = x.get("source")
                    if src and src not in stale_seen:
                        stale_seen.add(src)
                        stale.append(x)
            elif not trust[label][0] and label not in stale_seen:
                stale_seen.add(label)
                stale.append({"source": label, "reason": trust[label][1]})

        merged = {
            "type": ctype,
            "locs": locs,
            "status": status,
            "observed_values": sorted(observed),
            "value_ticks": value_ticks,
            "edges_expected": [list(e) for e in sorted(expected_edges, key=str)],
            "edges_hit": [list(e) for e in sorted(hit_edges, key=str)],
            "edges_hit_detail": [
                {"edge": list(e), "ticks": sorted(t, key=str)}
                for e, t in sorted(detail.items(), key=lambda kv: str(kv[0]))
            ],
            "edge_holes": [list(e) for e in sorted(edge_holes, key=str)],
            "holes": [],
            "updated_from": updated,
            "stale_from": stale,
        }
        mism = next((side.get("block_mismatches")
                     for _label, side in sides if side.get("block_mismatches")),
                    None)
        if mism:
            merged["block_mismatches"] = mism
        if any(side.get("baseline_inferred") for _label, side in sides):
            merged["baseline_inferred"] = True
        if has_strengths:
            merged["observed_strengths"] = sorted(strengths)
        if _has_universe(ctype):
            merged["holes"] = sorted({"True", "False"} - observed, key=str)
        missing = bool(locs) and (bool(merged["holes"]) or bool(edge_holes)
                                  or status != "observed")
        merged["missing_coverage"] = missing
        # unconditional teleport aid; prefer a source's syntax-aware command
        # (mchprs bare coords vs vanilla @s) so merged reports keep the
        # style of the replays they came from, else compute from locs
        merged["tp_command"] = next(
            (side.get("tp_command") for _label, side in sides
             if side.get("tp_command")),
            tp_command(locs))
        # structural identity must survive merges: the next generation's
        # merge (possibly cross-revision) verifies carryover by signature
        for _label, side in sides:
            if side.get("structure_sig"):
                merged["structure_sig"] = side["structure_sig"]
                merged["drivers_resolved"] = side.get("drivers_resolved") or []
                break
        if waived_edges:
            merged["waived_edges"] = sorted(waived_edges, key=str)
        out[name] = merged
    return out


def _merge_expr_point(pa, pb):
    point = dict(pa)
    expected = {tuple(v) for v in (pa.get("cases_expected") or [])}
    expected_b = {tuple(v) for v in (pb.get("cases_expected") or [])}
    if expected_b and expected_b != expected:
        point["warning"] = "cases_expected differs between sources; kept first"
    hits = ({tuple(v) for v in (pa.get("cases_hit") or [])}
            | {tuple(v) for v in (pb.get("cases_hit") or [])})
    vectors = ({tuple(v) for v in (pa.get("observed_vectors") or [])}
               | {tuple(v) for v in (pb.get("observed_vectors") or [])})
    point["cases_hit"] = [list(v) for v in sorted(hits)]
    point["observed_vectors"] = [list(v) for v in sorted(vectors)]
    # waivers are positional (input-index vectors): they union across
    # sources and leave the obligation; vectors are values, not ids, so no
    # cross-design remap is needed
    waived = ({tuple(v) for v in (pa.get("waived_cases") or [])}
              | {tuple(v) for v in (pb.get("waived_cases") or [])})
    if waived:
        point["waived_cases"] = [list(v) for v in sorted(waived)]
    required = expected - waived
    point["cases_missing"] = [list(v) for v in sorted(required - hits)]
    point["covered"] = bool(required) and required <= hits
    point["waived"] = not required
    if point["waived"]:
        point["tp_command"] = None
    return point


def _merge_cmp_point(pa, pb):
    point = dict(pa)
    observed = set(point.get("observed") or []) | set(pb.get("observed") or [])
    point["observed"] = sorted(observed)
    waived = (set(pa.get("waived_conditions") or [])
              | set(pb.get("waived_conditions") or []))
    if waived:
        point["waived_conditions"] = sorted(waived)
        if point.get("condition") in waived:
            point["waived"] = True
            point["covered"] = False
            point["tp_command"] = None
    expected = COMP_CONDITIONS.get(point.get("condition"))
    if expected is not None and not point.get("waived"):
        point["covered"] = expected <= observed
    return point


def _merge_points_by_key(points_a, points_b, key_fn, merge_one):
    by_key, order = {}, []
    for p in points_a:
        k = key_fn(p)
        by_key[k] = dict(p)
        order.append(k)
    for p in points_b:
        k = key_fn(p)
        by_key[k] = merge_one(by_key[k], p) if k in by_key else dict(p)
        if k not in by_key or k not in order:
            if k not in order:
                order.append(k)
    return [by_key[k] for k in order]


def _merge_order_points(points_a, la, points_b, lb):
    """Union order points per node at equivalence-class granularity.

    A collapsed point carries one class (C0); its exercised ticks union
    across sources and a point is covered when every non-waived class has
    been exercised in some source. Classes match by id, so the same driver
    set always yields the same class structure; verdict and structure come
    from the first source that carries them (a disagreement is flagged).
    Legacy sources without classes contribute their events for the record
    but cannot credit class coverage on their own.
    """
    by_node, out = {}, []
    for label, points in ((la, points_a), (lb, points_b)):
        for p in points:
            node = p.get("node")
            q = by_node.get(node)
            if q is None:
                classes = [dict(c,
                                exercised_ticks=sorted(
                                    set(c.get("exercised_ticks") or [])),
                                covered=bool(c.get("exercised_ticks")))
                           for c in (p.get("classes") or [])]
                if p.get("covered") and not any(
                        c["exercised_ticks"] for c in classes):
                    # source asserts coverage without per-tick detail:
                    # credit its classes, so a merged report never scores
                    # below a source
                    for c in classes:
                        c["covered"] = True
                q = {
                    "id": f"order:{node}",
                    "node": node,
                    "drivers": p.get("drivers"),
                    "drivers_unobserved": list(
                        p.get("drivers_unobserved") or []),
                    "verdict": p.get("verdict"),
                    "classes": classes,
                    "covered": bool(p.get("covered")),
                    "events": [],
                    "note": p.get("note"),
                    "tp_command": p.get("tp_command"),
                }
                by_node[node] = q
                out.append(q)
            else:
                if (p.get("verdict") and q.get("verdict")
                        and p["verdict"] != q["verdict"]):
                    q["warning"] = ("verdict differs between sources; "
                                    "kept first")
                if q["tp_command"] is None:
                    q["tp_command"] = p.get("tp_command")
                for c in p.get("classes") or []:
                    qc = next((x for x in q["classes"]
                               if x["id"] == c["id"]), None)
                    if qc is None:
                        q["classes"].append(dict(c))
                        continue
                    ticks = (set(qc.get("exercised_ticks") or [])
                             | set(c.get("exercised_ticks") or []))
                    qc["exercised_ticks"] = sorted(ticks)
                    qc["covered"] = bool(ticks) or bool(qc.get("covered"))
            events = p.get("events")
            if events is None and p.get("tick") is not None:
                # legacy per-event format (pre per-node points)
                events = [{
                    "tick": p["tick"],
                    "simultaneous_drivers": p.get("simultaneous_drivers") or [],
                    "target_changed_same_tick": p.get("target_changed_same_tick"),
                }]
            for e in events or []:
                e2 = dict(e)
                e2.setdefault("source", label)
                q["events"].append(e2)
            wset = set(p.get("waived_classes") or [])
            if wset:
                cur = set(q.get("waived_classes") or [])
                q["waived_classes"] = sorted(cur | wset)
    for q in out:
        q["simultaneous_driver_ticks"] = [e["tick"] for e in q["events"]]
        classes = q.get("classes") or []
        wset = set(q.get("waived_classes") or [])
        if classes:
            for c in classes:
                c["waived"] = c["id"] in wset
            required = [c for c in classes if c["id"] not in wset]
            q["covered"] = bool(required) and all(
                c.get("covered") for c in required)
            q["waived"] = not required
        else:
            q["covered"] = False
            q.setdefault("waived", False)
        if q.get("waived"):
            q["note"] = ("order coverage waived for this node (see "
                         "waived_classes and meta.waivers for the "
                         "justification)")
        if q["covered"] or q.get("waived"):
            q["tp_command"] = None
    out.sort(key=lambda q: str(q.get("node") or ""))
    return out


def _merge_glitch(ga, gb, la, lb):
    """Union of glitch-suppression records across two reports.

    Suppressed samples are per-replay facts, not coverage: concatenate the
    lists, tagging entries with their source when missing, and dedupe on
    (source, node, tick, stage) so --into merges stay idempotent. Per-node
    guard configs merge by node; a K disagreement between sources is kept
    from the first report and flagged. Older reports without the section
    merge as empty."""
    ga = ga or {}
    gb = gb or {}
    out = {"settle_guard": {}, "clock_sync": {}, "suppressed": []}

    sga, sgb = ga.get("settle_guard") or {}, gb.get("settle_guard") or {}
    out["settle_guard"] = {
        "enabled": bool(sga.get("enabled") or sgb.get("enabled")),
        "mode": sga.get("mode", sgb.get("mode")),
        "rule": sga.get("rule") or sgb.get("rule"),
        "per_node": {},
    }
    per = dict(sga.get("per_node") or {})
    for n, cfg in (sgb.get("per_node") or {}).items():
        if n in per:
            if per[n].get("K") != cfg.get("K"):
                per[n]["warning"] = ("K differs between sources; kept "
                                     f"{per[n].get('K')}")
        else:
            per[n] = dict(cfg)
    out["settle_guard"]["per_node"] = per

    csa, csb = ga.get("clock_sync") or {}, gb.get("clock_sync") or {}
    out["clock_sync"] = {
        "enabled": bool(csa.get("enabled") or csb.get("enabled")),
        "active": bool(csa.get("active") or csb.get("active")),
        "clock_events": (csa.get("clock_events") or 0)
                        + (csb.get("clock_events") or 0),
        "epoch_rule": csa.get("epoch_rule") or csb.get("epoch_rule"),
    }

    seen, merged = set(), []
    for label, g in ((la, ga), (lb, gb)):
        for e in g.get("suppressed") or []:
            e2 = dict(e)
            e2.setdefault("source", label)
            key = (e2["source"], e2.get("node"), e2.get("tick"),
                   e2.get("stage"))
            if key in seen:
                continue
            seen.add(key)
            merged.append(e2)
    merged.sort(key=lambda e: (str(e.get("node")), e.get("tick", 0),
                               str(e.get("stage"))))
    out["suppressed"] = merged
    return out


def _source_entry(label, origin, report):
    meta = report.get("meta") or {}
    entry = {
        "label": label,
        "total_ticks": meta.get("total_ticks"),
        "nodes": meta.get("nodes"),
    }
    replay = meta.get("replay")
    if isinstance(replay, dict) and replay.get("name"):
        entry["replay"] = replay["name"]
    if origin:
        entry["origin"] = origin
    return entry


def _structure_index(comps):
    """structure_sig -> component name; signatures shared by more than one
    component map to None (ambiguous identity: not mergeable)."""
    by_sig = {}
    for name, comp in (comps or {}).items():
        sig = (comp or {}).get("structure_sig")
        if sig:
            by_sig.setdefault(sig, []).append(name)
    return {sig: (names[0] if len(names) == 1 else None)
            for sig, names in by_sig.items()}


def _remap_source_points(a, id_map):
    """Re-key a source's cover points into the merge target's id space.

    Across RIL revisions node ids are per-dump; the structural match (see
    _structure_index) establishes which old node IS which new node. A point
    survives only if its node AND every driver it references map to
    current-design components: vectors/order events sampled through a block
    that is no longer a driver describe the old wiring, and a point for a
    retired node asks a question the current design no longer has."""
    expr, cmp_pts, order = [], [], []
    for p in a.get("expression_cover_points") or []:
        node = p.get("node")
        drivers = p.get("inputs") or []
        if node not in id_map or any(d not in id_map for d in drivers):
            continue
        q = dict(p)
        q["node"] = id_map[node]
        q["inputs"] = [id_map[d] for d in drivers]
        if str(q.get("id") or "").startswith("expr:"):
            q["id"] = "expr:" + str(q["node"])
        expr.append(q)
    for p in a.get("comparator_cover_points") or []:
        node = p.get("node")
        if node not in id_map:
            continue
        q = dict(p)
        q["node"] = id_map[node]
        pid = str(q.get("id") or "")
        if pid.startswith("cmp:"):
            parts = pid.split(":", 2)
            if len(parts) == 3:
                q["id"] = f"cmp:{q['node']}:{parts[2]}"
        cmp_pts.append(q)
    for p in a.get("update_order_points") or []:
        node = p.get("node")
        if node not in id_map:
            continue
        drivers = p.get("drivers")
        if isinstance(drivers, dict):
            if any(d not in id_map for d in drivers):
                continue
            ndrv = {id_map[d]: v for d, v in drivers.items()}
        elif isinstance(drivers, list):
            if any(d not in id_map for d in drivers):
                continue
            ndrv = [id_map[d] for d in drivers]
        else:
            ndrv = drivers
        events = []
        for e in p.get("events") or []:
            e2 = dict(e)
            sd = e2.get("simultaneous_drivers")
            if isinstance(sd, list):
                if any(d not in id_map for d in sd):
                    events = None
                    break
                e2["simultaneous_drivers"] = [id_map[d] for d in sd]
            events.append(e2)
        if events is None:
            continue
        classes = p.get("classes")
        drop = False
        new_classes = classes
        if isinstance(classes, list):
            new_classes = []
            for c in classes:
                c2 = dict(c)
                ords = c2.get("orderings")
                if isinstance(ords, list):
                    if any(x not in id_map for o in ords for x in o):
                        drop = True
                        break
                    c2["orderings"] = [[id_map[x] for x in o] for o in ords]
                new_classes.append(c2)
        if drop:
            continue
        q = dict(p)
        if new_classes is not None:
            q["classes"] = new_classes
        q["node"] = id_map[node]
        q["drivers"] = ndrv
        q["events"] = events
        if isinstance(q.get("drivers_unobserved"), list):
            q["drivers_unobserved"] = [
                id_map.get(d, d) for d in q["drivers_unobserved"]]
        if str(q.get("id") or "").startswith("order:"):
            q["id"] = "order:" + str(q["node"])
        order.append(q)
    return expr, cmp_pts, order


def _remap_glitch(g, id_map):
    """Node-remap a source's glitch log for cross-design merges; entries for
    retired nodes are dropped (their audit trail described the old design)."""
    out = dict(g or {})
    sup = []
    for e in (g or {}).get("suppressed") or []:
        node = e.get("node")
        if node is not None and node not in id_map:
            continue
        e2 = dict(e)
        if node is not None:
            e2["node"] = id_map[node]
        sup.append(e2)
    out["suppressed"] = sup
    sg = dict(out.get("settle_guard") or {})
    sg["per_node"] = {id_map[n]: c for n, c in
                      (sg.get("per_node") or {}).items() if n in id_map}
    out["settle_guard"] = sg
    return out


def merge_reports(a, b, label_a=None, label_b=None, origin_a=None, origin_b=None):
    """Union the coverage evidence of two reports for the same circuit.

    Within one RIL revision, components are matched by id. Across revisions
    (different RIL fingerprints) ids are meaningless -- the same physical
    torch can be %1 in one dump and %3 in the next -- so components are
    matched STRUCTURALLY: coverage carries over only when two components
    have identical type, positions, and resolved drivers (structure_sig),
    AND every one of the old component's drivers is itself unmodified --
    a driver rewired internally keeps its type and positions, so its
    downstream's signature is unchanged even though that driver changed.
    Position identity alone is not enough: the same torch at the same
    coordinates can be rewired, and evidence from the old wiring describes
    a different component. Net effect: a modification costs exactly the
    modified components and their FIRST downstream their old coverage;
    everything further downstream carries over."""
    ma, mb = a.get("meta") or {}, b.get("meta") or {}
    # MCHPRS names every dump "redpiler_dump", so the circuit name cannot
    # tell two designs apart: the RIL fingerprint is the real lineage check.
    # Reports without a stamp (older/hand-written) skip it.
    sha_a, sha_b = ma.get("ril_sha"), mb.get("ril_sha")
    cross = bool(sha_a and sha_b and sha_a != sha_b)
    if not cross and ma.get("circuit") != mb.get("circuit"):
        raise ValueError(
            f"reports are for different circuits: {ma.get('circuit')!r} vs "
            f"{mb.get('circuit')!r}")
    for rep, side in ((a, "first"), (b, "second")):
        for p in rep.get("expression_cover_points") or []:
            if "driver" in p:
                raise ValueError(
                    f"the {side} report uses the legacy per-driver expression "
                    "format; regenerate reports before merging")

    la = sanitize_label(label_a or source_label(a, "a"))
    lb = sanitize_label(label_b or source_label(b, "b"))
    if la == lb:
        lb = lb + "-b"

    comps_a = a.get("components") or {}
    comps_b = b.get("components") or {}
    id_map, retired_info, invalidated_info = {}, [], []
    if cross:
        unsigned = sorted({n for n, c in list(comps_a.items()) + list(comps_b.items())
                           if not (c or {}).get("structure_sig")})
        if unsigned:
            raise ValueError(
                f"reports were computed from different RIL revisions "
                f"({sha_a} vs {sha_b}) and component(s) "
                f"{', '.join('%' + n for n in unsigned)} carry no structural "
                "signature: regenerate both reports from their RILs so "
                "component identity (type, positions, drivers) can be "
                "verified before any coverage is carried over")
        idx_a, idx_b = _structure_index(comps_a), _structure_index(comps_b)
        for sig, nb in idx_b.items():
            na = idx_a.get(sig)
            if na is not None and nb is not None:
                id_map[na] = nb
        retired_info = [
            {"id": n, "type": (comps_a.get(n) or {}).get("type"),
             "structure_sig": (comps_a.get(n) or {}).get("structure_sig")}
            for n in comps_a if n not in id_map
        ]
        # carry rule: old evidence for a component is sound only when the
        # component itself AND every one of its drivers are unmodified. A
        # sig match proves identical type, positions and driver type/pos/ss
        # -- but a driver rewired INTERNALLY keeps its type and positions,
        # so its downstream's sig is unchanged even though that driver is
        # retired here. One more hop of checking closes the gap: every
        # driver must itself be matched. Driver ids that resolve to no
        # component in this report (hand-written reports) are unverifiable
        # and do not invalidate.
        carry = {}
        for n, c in comps_a.items():
            if n not in id_map:
                continue
            stale = [dr.get("id")
                     for dr in (c or {}).get("drivers_resolved") or []
                     if isinstance(dr, dict) and dr.get("id") in comps_a
                     and dr.get("id") not in id_map]
            if stale:
                invalidated_info.append(
                    {"id": n, "mapped_to": id_map[n], "stale_drivers": stale})
                continue
            carry[id_map[n]] = c
        # structural carryover: only components passing the carry rule may
        # accumulate evidence; everything else from the older revision
        # contributes nothing (retired and invalidated, both audited in meta)
        comps_a = carry
        expr_a, cmp_a, order_a = _remap_source_points(a, id_map)
        glitch_a = _remap_glitch(a.get("glitch_suppression"), id_map)
    else:
        expr_a = a.get("expression_cover_points") or []
        cmp_a = a.get("comparator_cover_points") or []
        order_a = a.get("update_order_points") or []
        glitch_a = a.get("glitch_suppression")
    comps = _merge_components(comps_a, comps_b, la, lb)
    # per-point alignment gates: a source whose build contradicts a point's
    # evidence positions cannot credit coverage there (see _point_alignment)
    expr = _merge_points_by_key(
        _gated_points(expr_a,
                      lambda p: _point_alignment(comps_a, p, "inputs")),
        _gated_points(b.get("expression_cover_points") or [],
                      lambda p: _point_alignment(comps_b, p, "inputs")),
        lambda p: p.get("node"), _merge_expr_point)
    cmp_pts = _merge_points_by_key(
        _gated_points(cmp_a,
                      lambda p: _point_alignment(comps_a, p, None)),
        _gated_points(b.get("comparator_cover_points") or [],
                      lambda p: _point_alignment(comps_b, p, None)),
        lambda p: p.get("id"), _merge_cmp_point)
    order_pts = _merge_order_points(
        _gated_points(order_a,
                      lambda p: _point_alignment(comps_a, p, "drivers")), la,
        _gated_points(b.get("update_order_points") or [],
                      lambda p: _point_alignment(comps_b, p, "drivers")), lb)
    glitch = _merge_glitch(glitch_a, b.get("glitch_suppression"), la, lb)

    stats = {}
    for rep in (a, b):
        for k, v in (rep.get("decode_stats") or {}).items():
            stats[k] = stats.get(k, 0) + (v or 0)

    # waived items (documented exclusions) leave every denominator, same
    # semantics as single reports; the *_waived keys report them separately
    toggle_waived = sum(len(c.get("waived_edges") or [])
                        for c in comps.values())
    expr_waived_points = sum(1 for p in expr if p.get("waived"))
    expr_waived_cases = sum(len(p.get("waived_cases") or []) for p in expr)
    order_waived_points = sum(1 for p in order_pts if p.get("waived"))
    order_waived_classes = sum(
        sum(1 for c in (p.get("classes") or []) if c.get("waived"))
        for p in order_pts)
    order_classes_exercised = sum(
        sum(1 for c in (p.get("classes") or [])
            if c.get("covered") and not c.get("waived"))
        for p in order_pts)
    order_classes_total = sum(
        sum(1 for c in (p.get("classes") or []) if not c.get("waived"))
        for p in order_pts)
    order_points_undetermined = sum(
        1 for p in order_pts
        if p.get("verdict") == "undetermined" and not p.get("waived"))
    cmp_waived_points = sum(1 for p in cmp_pts if p.get("waived"))
    summary = {
        "unobserved_nodes": [
            n for n, c in comps.items() if c.get("status") != "observed"
        ],
        # edge-level toggle coverage accumulated across sources (hits only
        # from alignment-trusted evidence; denominator = every node minus
        # waived edges)
        "toggle_coverage": (
            f"{sum(len(c.get('edges_hit') or []) for c in comps.values())}"
            f"/{sum(len(c.get('edges_expected') or []) for c in comps.values()) - toggle_waived}"
        ),
        "toggle_edges_total": sum(len(c.get("edges_expected") or [])
                                  for c in comps.values()),
        "toggle_waived": toggle_waived,
        "toggle_holes_total": sum(len(c.get("holes") or []) for c in comps.values()),
        "expression_points_covered": (
            f"{sum(1 for p in expr if p.get('covered'))}"
            f"/{len(expr) - expr_waived_points}"),
        "expression_cases_hit": (
            f"{sum(len(p.get('cases_hit') or []) for p in expr)}"
            f"/{sum(len(p.get('cases_expected') or []) for p in expr) - expr_waived_cases}"),

        "expression_waived_points": expr_waived_points,
        "expression_waived_cases": expr_waived_cases,
        "update_order_points": (
            f"{sum(1 for p in order_pts if p.get('covered'))}"
            f"/{len(order_pts) - order_waived_points}"
        ),
        "order_classes_exercised": (
            f"{order_classes_exercised}/{order_classes_total}"
        ),
        "order_points_undetermined": order_points_undetermined,
        "order_waived_points": order_waived_points,
        "order_waived_classes": order_waived_classes,
        "comparator_points_covered": (
            f"{sum(1 for p in cmp_pts if p.get('covered'))}"
            f"/{len(cmp_pts) - cmp_waived_points}"),
        "comparator_waived_points": cmp_waived_points,
        "glitches_suppressed": len(glitch.get("suppressed") or []),
    }
    # alignment warnings must not vanish in a merge: carry a source's note
    # forward so folded reports still flag coordinate-frame mismatch
    for key in ("position_alignment_warning", "partial_alignment_note"):
        note = next(((rep.get("summary") or {}).get(key) for rep in (a, b)),
                    None)
        if note:
            summary[key] = note

    # lineage carry-forward: folding an already-merged report keeps its
    # source entries (deduped by label) instead of collapsing them into one
    # wrapper; unmerged sides contribute their own entry
    sources, seen_labels = [], set()
    for side, label, origin in ((a, la, origin_a), (b, lb, origin_b)):
        sub = (side.get("meta") or {}).get("sources")
        if sub:
            for e in sub:
                lab = e.get("label")
                if lab and lab not in seen_labels:
                    seen_labels.add(lab)
                    sources.append(e)
            continue
        if label not in seen_labels:
            seen_labels.add(label)
            sources.append(_source_entry(label, origin, side))

    # lineage stamp: within a revision the fingerprint carries forward; a
    # cross-revision merge spans two designs, so its stamp records both and
    # any future fold takes the structural (cross) path again. A merged
    # report must always stay checkable, or the guard is bypassed one
    # generation in (a single-sided stamp is inherited so the next merge is
    # still checked).
    merged_sha = f"cross:{sha_a}+{sha_b}" if cross else (sha_a or sha_b)

    # waiver audit carry-forward: union both sides' records, deduped, so the
    # merged report keeps every justification that shaped its numbers
    wa_applied, wa_seen = [], set()
    wa_unmatched, wa_warnings = [], []
    for side in (a, b):
        wa = (side.get("meta") or {}).get("waivers") or {}
        for rec in wa.get("applied") or []:
            key = json.dumps([rec.get("node"), rec.get("what"),
                              rec.get("items"), rec.get("reason")],
                             sort_keys=True, default=str)
            if key not in wa_seen:
                wa_seen.add(key)
                wa_applied.append(rec)
        wa_unmatched.extend(wa.get("unmatched") or [])
        wa_warnings.extend(wa.get("warnings") or [])

    return {
        "meta": {
            "tool": "mycelium-mvp",
            "circuit": ma.get("circuit") or mb.get("circuit"),
            "backend": ma.get("backend") or mb.get("backend"),
            "nodes": len(comps),
            "merged": True,
            **({"ril_sha": merged_sha} if merged_sha else {}),
            **({"cross_design": {"from": sha_a, "to": sha_b,
                                 "id_remap": id_map,
                                 **({"driver_invalidated": invalidated_info}
                                    if invalidated_info else {})}}
               if cross else {}),
            **({"retired_components": retired_info} if retired_info else {}),
            **({"waivers": {"applied": wa_applied,
                            "unmatched": wa_unmatched,
                            "warnings": wa_warnings}}
               if (wa_applied or wa_unmatched or wa_warnings) else {}),
            "sources": sources,
        },
        "decode_stats": stats,
        "summary": summary,
        "components": comps,
        "expression_cover_points": expr,
        "update_order_points": order_pts,
        "comparator_cover_points": cmp_pts,
        "glitch_suppression": glitch,
    }
