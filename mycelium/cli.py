import argparse
import importlib.util
import json
from pathlib import Path

from .ril import parse_ril, pick_circuit, ril_fingerprint
from .flashback import load_replay
from .protocol import decode_packet, read_varint, block_packet_ids
from .coverage import WorldTimeline, build_report, scan_clock_ticks
from .merge import merge_reports, source_label


def cmd_report(args):
    ril_text = Path(args.ril).read_text()
    circuits = parse_ril(ril_text)
    circuit = pick_circuit(circuits, args.circuit)
    table = json.loads(Path(args.blockdata).read_text())

    # --settle-guard: auto (RIL-derived K, default) | off | integer override
    settle_guard = args.settle_guard
    if settle_guard not in ("auto", "off"):
        try:
            settle_guard = int(settle_guard)
        except ValueError:
            raise SystemExit(
                "[mycelium] --settle-guard expects 'auto', 'off', or an "
                f"integer K, got {args.settle_guard!r}")

    # map RIL component positions to their acceptable block types so the
    # timeline can flag genuine stream/world type divergences (wall torches
    # are alias-equivalent to torches and no longer flagged)
    from .coverage import ril_expected_types
    # per-table wire ids -- they moved between protocol generations, so the
    # table (not constants) decides which packets carry block changes
    block_ids = set(block_packet_ids(table))
    known_ids = set(table.get("packet_ids", {}).values())

    # --replay is repeatable: score each replay against the RIL and fold the
    # reports together, so one command accumulates a whole regression run
    report = None
    tl = None
    decode_fail_details = []  # (replay name, tick, error) for the hard-fail message
    replay_protocols = set()  # protocol_version values seen in replay metadata
    for replay_path in args.replay:
        meta, total_ticks, events = load_replay(replay_path)
        if meta:
            proto = meta.get("protocol_version", meta.get("protocolVersion"))
            if proto is not None:
                replay_protocols.add(proto)

        # --clock-sync: scan the stream for set_time packets up front; an
        # empty result means the replay carries no recognizable clock events
        # and the filter stays inactive (the settle guard still applies)
        clock_ticks = None
        if args.clock_sync:
            clock_ticks = scan_clock_ticks(events, table)
            if not clock_ticks:
                print(f"[mycelium] WARNING: --clock-sync requested but "
                      f"{replay_path} contains no recognizable set_time "
                      "packets (body-only recordings hide them); clock sync "
                      "is inactive for this replay")

        tl = WorldTimeline(table, ril_expected_types(circuit))
        for tick, kind, payload in events:
            if kind != "packet":
                continue
            # Packets for block-irrelevant types (entity motion, time,
            # sound, ...) are skipped, not counted as decode failures.
            try:
                pid, _ = read_varint(payload, 0)
            except ValueError:
                pid = None
            if pid in known_ids and pid not in block_ids:
                tl.decode_skipped += 1
                continue
            try:
                changes = decode_packet(payload, table, args.packet_ids,
                                        args.section_layout)
                tl.decode_ok += 1
                tl.apply(tick, changes)
            except ValueError as exc:
                tl.decode_fail += 1
                if len(decode_fail_details) < 8:
                    decode_fail_details.append(
                        (Path(replay_path).name, tick, str(exc)))

        waivers = None
        if args.waivers:
            from .waivers import load_waivers
            try:
                waivers = load_waivers(args.waivers)
            except (ValueError, OSError) as exc:
                raise SystemExit(f"[mycelium] waiver file error: {exc}")
        rep = build_report(circuit, tl, total_ticks, tp_style=args.tp_style,
                           clock_ticks=clock_ticks, settle_guard=settle_guard,
                           waivers=waivers)
        # lineage stamp: merges refuse to cross RIL revisions (see merge.py)
        rep["meta"]["ril_sha"] = ril_fingerprint(ril_text)
        if meta:
            rep["meta"]["replay"] = {
                "name": meta.get("name"),
                # Flashback zip metadata.json uses snake_case; extracted
                # dirs / older exports use camelCase -- accept both.
                "protocol_version": meta.get("protocol_version",
                                             meta.get("protocolVersion")),
                "data_version": meta.get("data_version",
                                         meta.get("dataVersion")),
            }
        if report is None:
            report = rep
            continue
        try:
            report = merge_reports(
                report, rep,
                label_b=source_label(rep, Path(replay_path).name),
                origin_b=replay_path,
            )
        except ValueError as exc:
            raise SystemExit(
                f"[mycelium] folding {replay_path} into the report failed: "
                f"{exc}")

    # Hard-fail gate: an undecodable packet means the decoder's framing or
    # world-table assumptions do not match this replay (e.g. a 1.20.4
    # blockdata table against a 1.21.8 stream), and every coverage number
    # computed from the rest of the stream would be silently wrong. Refuse
    # to write the report; --allow-decode-failures overrides.
    failures = report["decode_stats"]["packet_failures"]
    if failures and not args.allow_decode_failures:
        lines = [
            f"[mycelium] ERROR: {failures} packet(s) failed to decode; not "
            "writing a report from unreliable data "
            "(--allow-decode-failures overrides):"
        ]
        for name, tick, err in decode_fail_details:
            lines.append(f"  {name} tick {tick}: {err}")
        tbl_proto = table.get("protocol")
        mismatched = sorted(p for p in replay_protocols
                            if tbl_proto is not None and p != tbl_proto)
        if mismatched:
            lines.append(
                f"  replay metadata protocol={mismatched} but the blockdata "
                f"table declares protocol={tbl_proto}: the table does not "
                "match this replay -- pass the matching --blockdata "
                "(mycelium/data/blocks_1_21_8.json for 1.21.x)")
        else:
            lines.append("  hint: try --packet-ids no, or --section-layout "
                         "shift12 / shift32")
        raise SystemExit("\n".join(lines))

    merged_existing = False
    if args.into:
        into_path = Path(args.into)
        existing = json.loads(into_path.read_text())
        try:
            report = merge_reports(
                existing, report,
                label_b=source_label(report, Path(args.replay[-1]).name),
                origin_a=str(into_path), origin_b=args.replay[-1],
            )
        except ValueError as exc:
            raise SystemExit(f"[mycelium] merge into {args.into} failed: {exc}")
        out = Path(args.out) if args.out else into_path
    else:
        out = Path(args.out) if args.out else Path("report.json")
        # merge-into-existing: a report already at the output path is the
        # accumulated base -- merge into it instead of clobbering it
        if out.exists():
            try:
                existing = json.loads(out.read_text())
            except json.JSONDecodeError as exc:
                raise SystemExit(
                    f"[mycelium] {out} already exists but is not valid JSON "
                    f"({exc}); move it aside or delete it, then rerun")
            try:
                report = merge_reports(
                    existing, report,
                    label_b=source_label(report, Path(args.replay[-1]).name),
                    origin_a=str(out), origin_b=args.replay[-1],
                )
            except ValueError as exc:
                raise SystemExit(
                    f"[mycelium] merging into the existing {out} failed: "
                    f"{exc}")
            merged_existing = True
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2))
    if args.into or len(args.replay) > 1 or merged_existing:
        labels = ", ".join(s["label"] for s in report["meta"]["sources"])
        print(f"[mycelium] merged coverage from {len(report['meta']['sources'])} "
              f"sources ({labels})")
    s = report["summary"]
    d = report["decode_stats"]

    def _waived(n):
        return f" ({n} waived)" if n else ""

    print(f"[mycelium] wrote {out}")
    print(f"  toggle edges:    {s.get('toggle_coverage', '?')}"
          f"{_waived(s.get('toggle_waived', 0))}")
    print(f"  expression:      {s['expression_points_covered']} merge nodes "
          f"fully covered{_waived(s.get('expression_waived_points', 0))}, "
          f"{s['expression_cases_hit']} canonical input-case "
          f"vectors{_waived(s.get('expression_waived_cases', 0))}")
    print(f"  order:           {s['update_order_points']} merge nodes "
          f"fully covered{_waived(s.get('order_waived_points', 0))}, "
          f"{s.get('order_classes_exercised', '?')} order classes "
          f"exercised{_waived(s.get('order_waived_classes', 0))}"
          + (f", {s['order_points_undetermined']} loop-sensitive pending"
             if s.get("order_points_undetermined") else ""))
    wa = (report.get("meta") or {}).get("waivers") or {}
    for warn in wa.get("warnings") or []:
        print(f"  waiver warning:  {warn}")
    if wa.get("applied"):
        print(f"  waivers:         {len(wa['applied'])} applied "
              f"(see meta.waivers for reasons)")
    gs = report.get("glitch_suppression") or {}
    sg = gs.get("settle_guard") or {}
    cs = gs.get("clock_sync") or {}
    sg_desc = (f"on (K from RIL depths)" if sg.get("mode") == "auto"
               else f"on (K={sg.get('mode')})" if sg.get("enabled")
               else "off")
    cs_desc = (f"on ({cs.get('clock_events', 0)} clock events"
               + (")" if cs.get("active") else ", inactive)")) \
        if cs.get("enabled") else "off"
    print(f"  glitch filter:   settle-guard {sg_desc}, clock-sync {cs_desc}; "
          f"{len(gs.get('suppressed') or [])} sample(s) suppressed")
    print(f"  packet decode:   {d['packet_ok']} ok, {d['packet_failures']} failed, "
          f"{d.get('non_block_skipped', 0)} non-block skipped, "
          f"{d['unknown_block_states']} unknown states")
    if d["packet_failures"]:
        print("  hint: try --packet-ids no, or --section-layout shift12 / shift32")
    if s.get("position_alignment_warning"):
        print(f"  WARNING: {s['position_alignment_warning']}")
    if s.get("partial_alignment_note"):
        print(f"  note: {s['partial_alignment_note']}")
    if s.get("block_type_mismatches"):
        print(f"  note: {s['block_type_mismatches']} component(s) have stream "
              f"events at positions whose block type is not an acceptable "
              f"variant of the RIL type; see block_mismatches in the report")


def cmd_summary(args):
    """Standalone coverage viewer: reads ANY report JSON -- from report,
    merge, or live mode -- and prints one row per component: what was hit
    (STATUS + HIT columns) next to what is still owed. With --missing,
    prints only the components that still owe coverage."""
    from .gaps import format_missing_table
    report = json.loads(Path(args.report).read_text())
    print(format_missing_table(report, show_all=not args.missing))


def cmd_merge(args):
    pa, pb = Path(args.reports[0]), Path(args.reports[1])
    a = json.loads(pa.read_text())
    b = json.loads(pb.read_text())
    try:
        merged = merge_reports(
            a, b,
            label_a=args.label_a or source_label(a, pa.stem),
            label_b=args.label_b or source_label(b, pb.stem),
            origin_a=str(pa), origin_b=str(pb),
        )
    except ValueError as exc:
        raise SystemExit(f"[mycelium] merge failed: {exc}")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(merged, indent=2))
    labels = ", ".join(s["label"] for s in merged["meta"]["sources"])
    s = merged["summary"]

    def _waived(n):
        return f" ({n} waived)" if n else ""

    print(f"[mycelium] merged {labels} -> {out}")
    print(f"  toggle edges:    {s.get('toggle_coverage', '?')}"
          f"{_waived(s.get('toggle_waived', 0))}")
    print(f"  expression:      {s['expression_points_covered']} points, "
          f"{s['expression_cases_hit']} cases"
          f"{_waived(s.get('expression_waived_cases', 0))}")
    print(f"  comparator:      {s['comparator_points_covered']}"
          f"{_waived(s.get('comparator_waived_points', 0))}")
    print(f"  order:           {s['update_order_points']} nodes, "
          f"{s.get('order_classes_exercised', '?')} order classes "
          f"exercised{_waived(s.get('order_waived_classes', 0))}"
          + (f", {s['order_points_undetermined']} loop-sensitive pending"
             if s.get("order_points_undetermined") else ""))


def cmd_dump_replay(args):
    meta, total_ticks, events = load_replay(args.replay)
    if meta:
        print(f"replay: {meta.get('name')} protocol={meta.get('protocolVersion')} "
              f"data={meta.get('dataVersion')}")
    print(f"ticks: {total_ticks}, events: {len(events)}")
    shown = 0
    for tick, kind, payload in events:
        if kind == "packet" and shown < args.limit:
            print(f"  t={tick} packet {len(payload)}B: {payload[:24].hex()}")
            shown += 1


def cmd_gen_blockdata(args):
    path = Path(__file__).parent.parent / "tools" / "gen_blockdata.py"
    spec = importlib.util.spec_from_file_location("gen_blockdata", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.generate(args.mchprs, args.out)


def cmd_live(args):
    ril_text = Path(args.ril).read_text()
    circuits = parse_ril(ril_text)
    circuit = pick_circuit(circuits, args.circuit)
    table = json.loads(Path(args.blockdata).read_text())
    from .capture import TcpdumpSource
    from .live import run_live
    source = TcpdumpSource(port=args.port, server=args.server,
                           iface=args.iface)
    try:
        run_live(circuit, table, source, args.out, args.hitlog,
                 flush_interval=args.flush_interval, seconds=args.seconds,
                 packet_ids=args.packet_ids,
                 section_layout=args.section_layout,
                 lineage_sha=ril_fingerprint(ril_text),
                 debug_updates=args.debug_updates)
    except RuntimeError as exc:
        raise SystemExit(f"[mycelium] {exc}")


def cmd_doctor(args):
    from .capture import doctor
    ok = doctor(server=args.server, port=args.port, iface=args.iface,
                timeout=args.timeout)
    raise SystemExit(0 if ok else 1)


def main():
    ap = argparse.ArgumentParser(prog="mycelium")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("report", help="generate coverage report from RIL + replay")
    r.add_argument("--ril", required=True)
    r.add_argument("--replay", required=True, action="append",
                   help="replay zip; repeat the flag to score several "
                        "replays and fold them into one report")
    r.add_argument("--out", default=None,
                   help="output path (default: report.json; if a report "
                        "already exists there, coverage is merged into it "
                        "instead of overwriting)")
    r.add_argument("--waivers", default=None,
                   help="JSON waiver file: documented exclusions from "
                        "coverage obligations (reason required)")
    r.add_argument("--into", default=None,
                   help="existing report JSON to merge this replay's "
                        "coverage into (the output path already merges into "
                        "an existing report automatically)")
    r.add_argument(
        "--blockdata",
        default=str(Path(__file__).parent / "data" / "blocks_1_21_8.json"),
        help="block state / packet id table for the replay's MC version "
             "(default: 1.21.8; use blocks_1_20_4.json for 1.20.4 replays)",
    )
    r.add_argument("--allow-decode-failures", action="store_true",
                   help="write the report even if some packets failed to "
                        "decode; by default any decode failure aborts the "
                        "run, since it usually means the wrong blockdata "
                        "table for this replay")
    r.add_argument("--circuit", default="last", help="'last', 'first', index, or name")
    r.add_argument("--packet-ids", default="auto", choices=["auto", "yes", "no"])
    r.add_argument("--section-layout", default="auto",
                      choices=["auto", "shift32", "shift12", "v1218",
                               "v1218_fixpos"])
    r.add_argument("--tp-style", default="auto",
                      choices=["auto", "vanilla", "mchprs"],
                      help="syntax for generated /tp commands: mchprs uses "
                           "bare coordinates (/tp x y z), vanilla uses a "
                           "selector (/tp @s x y z); auto picks mchprs for "
                           "redpiler/MCHPRS circuits, vanilla otherwise")
    r.add_argument("--settle-guard", default="auto",
                      help="glitch suppression from RIL topology: 'auto' "
                           "(default) derives a per-node stabilization "
                           "window K = max driver hop-depth and drops "
                           "transient output excursions inside it; 'off' "
                           "disables the guard; an integer forces a uniform "
                           "K on every node")
    r.add_argument("--clock-sync", action="store_true",
                      help="only count transitions at world-clock epoch "
                           "boundaries: a recorded set_time packet at tick b "
                           "keeps transitions at ticks b and b+1, everything "
                           "else is suppressed as unaligned. Needs the replay "
                           "to contain set_time packets (id-prefixed frames); "
                           "vanilla every-tick time broadcasts make this a "
                           "pass-through, clocked MCHPRS runs get clean "
                           "epoch sampling")
    r.set_defaults(func=cmd_report)

    s = sub.add_parser(
        "live",
        help="live coverage: listen on the client<->server TCP connection, "
             "refresh the report every --flush-interval seconds, and log "
             "every newly hit coverpoint (needs sudo)")
    s.add_argument("--ril", required=True)
    s.add_argument("--server", default="127.0.0.1",
                   help="server address the client connects to "
                        "(default: 127.0.0.1)")
    s.add_argument("--port", type=int, default=25565)
    s.add_argument("--iface", default=None,
                   help="capture interface (default: lo0 for localhost, "
                        "en0 otherwise)")
    s.add_argument("--out", default="live_report.json",
                   help="report file rewritten every flush interval "
                        "(default: live_report.json)")
    s.add_argument("--hitlog", default="hits.log",
                   help="append-only log: every redstone component update, "
                        "every newly hit coverpoint, and session markers "
                        "(created at startup; restarting resumes it -- no "
                        "duplicate entries; console HIT announcements are "
                        "per-session)")
    s.add_argument("--debug-updates", action="store_true",
                   help="debug: also echo every redstone component UPDATE "
                        "line to stdout. They are ALWAYS recorded in "
                        "--hitlog; off by default because they flood the "
                        "output on busy builds")
    s.add_argument("--flush-interval", type=float, default=10.0,
                   help="seconds between report refreshes (default: 10)")
    s.add_argument("--seconds", type=float, default=None,
                   help="stop after N seconds (default: run until Ctrl-C)")
    s.add_argument("--blockdata",
                   default=str(Path(__file__).parent / "data" / "blocks_1_21_8.json"),
                   help="block state / packet id table for the server's MC "
                        "version (default: 1.21.8)")
    s.add_argument("--circuit", default="last",
                   help="'last', 'first', index, or name")
    s.add_argument("--packet-ids", default="auto",
                   choices=["auto", "yes", "no"])
    s.add_argument("--section-layout", default="auto",
                   choices=["auto", "shift32", "shift12", "v1218",
                            "v1218_fixpos"])
    s.set_defaults(func=cmd_live)

    d = sub.add_parser(
        "doctor",
        help="diagnose the live-capture stack on this machine (OS, "
             "privileges, tcpdump, interface, parse chain); run it and "
             "paste the output when 'live' captures nothing on a new "
             "machine")
    d.add_argument("--server", default="127.0.0.1",
                   help="server address to probe (default: 127.0.0.1)")
    d.add_argument("--port", type=int, default=25565)
    d.add_argument("--iface", default=None,
                    help="capture interface (default: lo0 for localhost, "
                         "en0 otherwise)")
    d.add_argument("--timeout", type=float, default=4.0,
                    help="seconds to gather probe traffic (default: 4)")
    d.set_defaults(func=cmd_doctor)

    m = sub.add_parser("merge", help="merge two Mycelium reports (union of coverage)")
    m.add_argument("reports", nargs=2, help="two report JSON files (same circuit)")
    m.add_argument("--out", default="merged.json")
    m.add_argument("--label-a", default=None, help="source label for report A")
    m.add_argument("--label-b", default=None, help="source label for report B")
    m.set_defaults(func=cmd_merge)

    ms = sub.add_parser(
        "summary",
        help="print a per-component coverage summary: node, type, "
             "location, a /tp command to teleport to it, a STATUS column "
             "(covered / covered (waived) / partial / missing / unobserved "
             "/ no_loc), a HIT column (hit toggle edges, hit expression "
             "vectors, order pairs, comparator outcomes, waived items), "
             "and the exact missing items (toggle edges, expression "
             "vectors, order pairs, comparator conditions)")
    ms.add_argument("report",
                    help="report JSON to inspect (from report, merge, or "
                         "live mode)")
    ms.add_argument(
        "--missing", action="store_true",
        help="print only the components that still owe coverage: the "
             "gaps-only table, without the STATUS and HIT columns")
    ms.set_defaults(func=cmd_summary)

    d = sub.add_parser("dump-replay", help="debug: list replay events")
    d.add_argument("replay")
    d.add_argument("--limit", type=int, default=20)
    d.set_defaults(func=cmd_dump_replay)

    g = sub.add_parser("gen-blockdata", help="generate block/packet table from an MCHPRS checkout")
    g.add_argument("--mchprs", required=True, help="path to MCHPRS repo checkout")
    g.add_argument(
        "--out", default=None,
        help="output path (default: mycelium/data/blocks_<version>.json, auto-detected)",
    )
    g.set_defaults(func=cmd_gen_blockdata)

    args = ap.parse_args()
    args.func(args)
