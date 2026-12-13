"""Missing-coverage table: one row per component that still owes coverage,
with the exact gaps and a /tp command to teleport to it.

show_all is the default view of the CLI's `summary` command (its
`--missing` flag selects the gaps-only table): EVERY component appears,
with the same gap text plus a STATUS column and a HIT column (hit toggle
edges, hit expression vectors, order pairs, comparator outcomes), so one
table answers "what has been proven AND what is still owed".

Waived items have already left `holes` / `cases_missing` when the report was
built (see waivers.py), so this module only reads the obligation fields --
waivers are never re-shown as missing. In the full view they surface as hit
entries via the audit fields (`waived_edges`, `waived_cases`,
`waived_conditions`, `waived`). Fully waived points carry `waived`.
"""

# comparator condition outcomes, mirroring build_comparator_points
CMP_FULL = {
    "a_eq_b": ("eq", "neq"),
    "a_gt_b": ("gt", "lte"),
    "a_zero": ("zero", "nonzero"),
    "b_zero": ("zero", "nonzero"),
}


def fmt_value(v):
    if isinstance(v, bool):
        return "on" if v else "off"
    return str(v)


def _fmt_edge(e):
    return f"{fmt_value(e[0])}\u2192{fmt_value(e[1])}"


def _fmt_loc(locs):
    return "; ".join(f"{x},{y},{z}" for x, y, z in locs or [])


def _node_sort_key(name):
    try:
        return (0, int(name), "")
    except (TypeError, ValueError):
        return (1, 0, str(name))


def collect_gaps(report):
    """Gap rows from a report dict, sorted by node id: each row is
    {"node", "type", "locs", "tp", "gaps": [str, ...]}. Toggle holes,
    expression/order/comparator obligations and observation problems are
    merged per component, so one row answers "what do I still need to
    exercise HERE?"."""
    comps = report.get("components") or {}
    rows = {}

    def row(node):
        r = rows.get(node)
        if r is None:
            c = comps.get(node) or {}
            r = rows[node] = {
                "node": node,
                "type": c.get("type"),
                "locs": c.get("locs") or [],
                "tp": c.get("tp_command"),
                "gaps": [],
            }
        return r

    for name, c in comps.items():
        gaps = []
        status = c.get("status")
        holes = c.get("holes") or []
        if status == "no_loc":
            gaps.append("no Loc in RIL: unobservable, no teleport target")
        elif status == "unobserved":
            # an unobserved node keeps its full expected edge set as holes;
            # listing every edge would bury the actionable line
            if holes:
                gaps.append(f"never observed: {len(holes)} toggle edge(s) "
                            "unproven")
        elif holes:
            gaps.append("toggle: " + ", ".join(_fmt_edge(e) for e in holes))
        if c.get("block_mismatches"):
            gaps.append("stream/world type divergence: events there not "
                        "counted")
        if gaps:
            row(name)["gaps"].extend(gaps)

    for p in report.get("expression_cover_points") or []:
        if p.get("covered") or p.get("waived"):
            continue
        missing = p.get("cases_missing") or []
        if missing:
            vecs = " ".join(
                "(" + ",".join(fmt_value(v) for v in case) + ")"
                for case in missing)
            row(p["node"])["gaps"].append("expr missing: " + vecs)

    for p in report.get("update_order_points") or []:
        if p.get("covered") or p.get("waived"):
            continue
        classes = p.get("classes") or []
        if not classes:
            n_ev = len(p.get("simultaneous_driver_ticks") or [])
            row(p["node"])["gaps"].append(
                "order: loop-sensitive node, classes pending enumeration"
                + (f" ({n_ev} same-tick event(s) observed)" if n_ev else ""))
            continue
        owed = [c["id"] for c in classes
                if not c.get("covered") and not c.get("waived")]
        if owed:
            row(p["node"])["gaps"].append(
                f"order: class {'/'.join(owed)} unexercised -- needs >=1 "
                f"same-tick event among its {len(p.get('drivers') or [])} "
                "drivers")

    for p in report.get("comparator_cover_points") or []:
        if p.get("covered") or p.get("waived"):
            continue
        full = set(CMP_FULL.get(p.get("condition"), ()))
        missing = sorted(full - set(p.get("observed") or []))
        if missing:
            row(p["node"])["gaps"].append(
                f"comparator[{p.get('mode')}]: {p.get('condition')} missing "
                + ", ".join(missing))

    return [rows[n] for n in sorted(rows, key=_node_sort_key)]


def _fmt_vecs(vecs):
    return " ".join("(" + ",".join(fmt_value(v) for v in case) + ")"
                    for case in vecs)


def collect_full_rows(report):
    """A row for EVERY component (and every cover-point node), each with
    what was hit (`hits`), what is still owed (`gaps`), and a `status`
    label: covered / covered (waived) / partial / missing / unobserved /
    no_loc. Sorted by node id like collect_gaps."""
    comps = report.get("components") or {}
    rows = {}

    def row(node):
        r = rows.get(node)
        if r is None:
            c = comps.get(node) or {}
            r = rows[node] = {
                "node": node,
                "type": c.get("type"),
                "locs": c.get("locs") or [],
                "tp": c.get("tp_command"),
                "gaps": [],
                "hits": [],
                "status": None,
            }
        return r

    # gaps: reuse collect_gaps' exact text -- one source of truth
    for r in collect_gaps(report):
        row(r["node"])["gaps"] = r["gaps"]

    # every component and every point node gets a row, covered or not
    for name in comps:
        row(name)
    point_keys = ("expression_cover_points", "update_order_points",
                  "comparator_cover_points")
    for key in point_keys:
        for p in report.get(key) or []:
            row(p["node"])

    # toggle hits + waived edges, per component
    for name, c in comps.items():
        r = row(name)
        hit_edges = c.get("edges_hit") or []
        if hit_edges:
            r["hits"].append(
                "toggle: " + ", ".join(_fmt_edge(e) for e in hit_edges))
        waived_edges = c.get("waived_edges") or []
        if waived_edges:
            r["hits"].append(
                "toggle waived: " + ", ".join(_fmt_edge(e) for e in waived_edges))

    # expression points: the canonical hit vectors, plus waivers
    for p in report.get("expression_cover_points") or []:
        r = row(p["node"])
        wc = p.get("waived_cases") or []
        if wc:
            r["hits"].append("expr waived: " + _fmt_vecs(wc))
        if p.get("waived"):
            continue
        hit = p.get("cases_hit") or []
        if hit:
            exp = p.get("cases_expected") or []
            r["hits"].append(f"expr {len(hit)}/{len(exp)}: " + _fmt_vecs(hit))

    # order points: the pair space is N(N-1) and can explode -- counts only
    for p in report.get("update_order_points") or []:
        r = row(p["node"])
        wset = set(p.get("waived_classes") or [])
        for c in p.get("classes") or []:
            if c["id"] in wset or c.get("waived"):
                r["hits"].append(f"order {c['id']} waived")
            elif c.get("covered"):
                verdict = p.get("verdict")
                r["hits"].append(
                    f"order {c['id']} exercised"
                    + (f" ({verdict})" if verdict else ""))
        if not (p.get("classes") or []) and (
                p.get("simultaneous_driver_ticks") or []):
            r["hits"].append(
                f"order: {len(p['simultaneous_driver_ticks'])} event(s), "
                "classes pending")

    # comparator points: the outcomes observed so far
    for p in report.get("comparator_cover_points") or []:
        r = row(p["node"])
        cond = p.get("condition")
        mode = p.get("mode")
        wcond = p.get("waived_conditions") or []
        if wcond:
            r["hits"].append(f"cmp[{mode}] waived: " + ", ".join(wcond))
        if p.get("waived"):
            continue
        obs = p.get("observed") or []
        if obs:
            r["hits"].append(f"cmp[{mode}] {cond}: " + ", ".join(obs))

    # status labels
    waived_nodes = {p["node"] for key in point_keys
                    for p in (report.get(key) or []) if p.get("waived")}
    for node, r in rows.items():
        c = comps.get(node) or {}
        st = c.get("status")
        if st == "no_loc":
            r["status"] = "no_loc"
        elif r["gaps"]:
            r["status"] = ("unobserved" if st == "unobserved"
                           else "partial" if r["hits"] else "missing")
        elif node in waived_nodes or c.get("waived_edges"):
            r["status"] = "covered (waived)"
        else:
            r["status"] = "covered"

    return [rows[n] for n in sorted(rows, key=_node_sort_key)]


HEADERS = ("NODE", "TYPE", "LOC", "TP", "MISSING")
ALL_HEADERS = ("NODE", "TYPE", "LOC", "TP", "STATUS", "HIT", "MISSING")


def _cell(r, col):
    if col == "NODE":
        return f"%{r['node']}"
    if col == "TYPE":
        return r["type"] or "?"
    if col == "LOC":
        return _fmt_loc(r["locs"]) or "-"
    if col == "TP":
        return r["tp"] or "-"
    return "; ".join(r["gaps"])


def _cell_full(r, col):
    if col == "STATUS":
        return r["status"] or "?"
    if col == "HIT":
        return "; ".join(r["hits"]) or "-"
    return _cell(r, col)


def format_missing_table(report, show_all=False):
    """Terminal-ready table. Default: every component that still owes
    coverage. show_all (--all): every component, with STATUS and HIT
    columns -- what was proven next to what is still owed."""
    if not show_all:
        rows = collect_gaps(report)
        if not rows:
            return ("missing coverage: none -- every obligation is "
                    "covered or waived")
        headers, cell = HEADERS, _cell
        title = f"missing coverage ({len(rows)} component(s)):"
    else:
        rows = collect_full_rows(report)
        if not rows:
            return "coverage report: no components in report"
        covered = sum(1 for r in rows if r["status"].startswith("covered"))
        headers, cell = ALL_HEADERS, _cell_full
        title = (f"coverage report ({len(rows)} component(s): "
                 f"{covered} covered, {len(rows) - covered} not fully "
                 "covered):")
    widths = {h: max(len(h), max(len(cell(r, h)) for r in rows))
              for h in headers}

    def line(cells):
        return "  ".join(c.ljust(widths[h])
                         for h, c in zip(headers, cells)).rstrip()

    out = [title,
           line(headers),
           line(["-" * widths[h] for h in headers])]
    for r in rows:
        out.append(line([cell(r, h) for h in headers]))
    return "\n".join(out)
