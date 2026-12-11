"""Missing-coverage table: one row per component that still owes coverage,
with the exact gaps and a /tp command to teleport to it.

Waived items have already left `holes` / `cases_missing` when the report was
built (see waivers.py), so this module only reads the obligation fields --
waivers are never re-shown as missing. Fully waived points carry `waived`.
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
        missing = p.get("cases_missing") or []
        if missing:
            pairs = ", ".join(f"first %{i}, last %{j}" for i, j in missing)
            row(p["node"])["gaps"].append(
                f"order missing ({len(missing)}): " + pairs)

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


HEADERS = ("NODE", "TYPE", "LOC", "TP", "MISSING")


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


def format_missing_table(report):
    """Terminal-ready table of every component that still owes coverage."""
    rows = collect_gaps(report)
    if not rows:
        return "missing coverage: none -- every obligation is covered or waived"
    widths = {h: max(len(h), max(len(_cell(r, h)) for r in rows))
              for h in HEADERS}

    def line(cells):
        return "  ".join(c.ljust(widths[h])
                         for h, c in zip(HEADERS, cells)).rstrip()

    out = [f"missing coverage ({len(rows)} component(s)):",
           line(HEADERS),
           line(["-" * widths[h] for h in HEADERS])]
    for r in rows:
        out.append(line([_cell(r, h) for h in HEADERS]))
    return "\n".join(out)
