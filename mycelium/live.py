"""Live coverage collection: accumulate clientbound block updates from a
packet source (see capture.py), rewrite the report file every flush_interval
seconds, and append every newly-hit coverpoint to a log.

The hit log is the audit trail: one line per coverpoint the moment the
stream proves it, with the synthetic tick (20/s wall clock, matching MC's
tick rate) at which the evidence arrived. Restarting against an existing log
resumes it -- already-logged hits are never repeated.
"""
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

from .coverage import (COV_PROP, WorldTimeline, build_report,
                       ril_expected_types, state_value)
from .gaps import fmt_value
from .protocol import decode_packet

TICKS_PER_SECOND = 20  # Minecraft's tick rate: the synthetic live clock

# "redstone components" for the update log = the blocks the coverage
# pipeline tracks (COV_PROP): redstone wire/torch/lamp, lever, button,
# pressure plate, repeater, comparator, observer, target, and the other
# redstone-ish blocks. Untracked blocks (stone, air, ...) are ignored --
# they carry no coverage signal and would only add noise.
REDSTONE_COMPONENTS = frozenset(COV_PROP)

HIT_RE = re.compile(
    r"^(\S+)\s+tick\s+(\d+)\s+HIT\s+(toggle|expr|order|cmp)\s+%?(\S+)\s+(.*)$")
UPDATE_RE = re.compile(
    r"^(\S+)\s+tick\s+(\d+)\s+UPDATE\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$")


def _iso(t):
    return datetime.fromtimestamp(t).strftime("%Y-%m-%dT%H:%M:%S")


def hit_signatures(report):
    """Every hit coverpoint in a report as (kind, node, item) tuples:
    toggle edges, expression case vectors, order (first,last) pairs, and
    comparator condition outcomes."""
    sigs = set()
    for name, c in (report.get("components") or {}).items():
        for e in c.get("edges_hit") or []:
            sigs.add(("toggle", str(name),
                      f"{fmt_value(e[0])}\u2192{fmt_value(e[1])}"))
    for p in report.get("expression_cover_points") or []:
        for vec in p.get("cases_hit") or []:
            sigs.add(("expr", str(p["node"]),
                      "(" + ",".join(fmt_value(v) for v in vec) + ")"))
    for p in report.get("update_order_points") or []:
        for pair in p.get("cases_hit") or []:
            sigs.add(("order", str(p["node"]),
                      f"first %{pair[0]}, last %{pair[1]}"))
    for p in report.get("comparator_cover_points") or []:
        for obs in p.get("observed") or []:
            sigs.add(("cmp", str(p["node"]), f"{p['condition']}={obs}"))
    return sigs


def load_hitlog(path):
    """The set of (kind, node, item) HIT signatures in a log file, for
    inspection/verification. Live sessions do NOT seed their dedup from it
    -- every session re-announces the hits it observes (see LiveCollector).
    UPDATE lines are observations, not coverpoints -- skipped."""
    seen = set()
    p = Path(path)
    if not p.exists():
        return seen
    for line in p.read_text().splitlines():
        m = HIT_RE.match(line.strip())
        if m:
            seen.add((m.group(3), m.group(4), m.group(5)))
    return seen


def is_redstone(name):
    """True for block names that are redstone components (for the update
    log): exactly the blocks the coverage pipeline tracks."""
    return name in REDSTONE_COMPONENTS


def session_line(path, text, clock=time.time):
    """Append a `#`-prefixed session marker to the hit log, creating the
    file if needed. Markers make the log exist from t=0 (an empty session
    is distinguishable from one that never started) and delimit restarts;
    load_hitlog ignores them -- both line regexes are timestamp-anchored."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a") as fh:
        fh.write(f"# {_iso(clock())}  {text}\n")


def append_updates(path, updates, clock=time.time, echo=False):
    """Append one UPDATE line per decoded redstone-component block change
    to the hit log. Updates are observations, not coverpoints: they are
    never deduplicated and never counted as hits. Echoing to stdout is a
    debug feature (live --debug-updates): on a busy build the UPDATE firehose
    buries the flush lines and HIT lines that actually matter."""
    stamp = _iso(clock())
    lines = []
    for tick, pos, name, old, new in updates:
        loc = f"{pos[0]},{pos[1]},{pos[2]}"
        lines.append(f"{stamp}  tick {tick}  UPDATE  {name}  {loc}  "
                     f"{fmt_value(old)}\u2192{fmt_value(new)}")
    if lines:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a") as fh:
            for line in lines:
                fh.write(line + "\n")
                if echo:
                    print(line)
    return lines


def append_hits(path, hits, tick, clock=time.time):
    """Append hit lines to the log (and echo them to stdout). Returns the
    lines written."""
    stamp = _iso(clock())
    lines = [f"{stamp}  tick {tick}  HIT  {kind}  %{node}  {item}"
             for kind, node, item in sorted(hits)]
    if lines:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a") as fh:
            for line in lines:
                fh.write(line + "\n")
                print(line)
    return lines


class LiveCollector:
    """Accumulates decoded block updates into a WorldTimeline, rewrites the
    report file atomically on every flush, and logs newly-hit coverpoints."""

    def __init__(self, circuit, table, out_path, hitlog_path,
                 packet_ids="auto", section_layout="auto", lineage_sha=None,
                 clock=time.time):
        self.circuit = circuit
        self.table = table
        self.out_path = Path(out_path)
        self.hitlog_path = Path(hitlog_path)
        self.packet_ids = packet_ids
        self.section_layout = section_layout
        self.lineage_sha = lineage_sha
        self.clock = clock
        self.tl = WorldTimeline(table, ril_expected_types(circuit))
        self.start = clock()
        # Per-session dedup ONLY -- the hit log is a cumulative record, not
        # a suppression list. Signatures are positional (%node) plus generic
        # edges, so they collide across circuits; seeding `seen` from an old
        # log once silenced every hit of a new session (the report kept
        # counting coverage while the terminal stayed quiet). Each session
        # announces every coverpoint it observes; within a session, `seen`
        # still stops repeated report rebuilds from re-announcing a hit.
        self.seen = set()
        self.fail_streak = 0
        self.updates = 0
        self.since_flush = set()  # hits logged since the last flush (status line)
        self._warned = False

    def add(self, elapsed, frame):
        """One clientbound block-change packet frame (id-prefixed).
        Returns the list of (pos, old_value, new_value, block_name) changes
        recorded (empty on decode failure or no-ops), so callers can log
        them; the timeline itself is updated regardless."""
        tick = max(0, int(elapsed * TICKS_PER_SECOND))
        try:
            changes = decode_packet(frame, self.table, self.packet_ids,
                                    self.section_layout)
        except ValueError as exc:
            self.tl.decode_fail += 1
            self.fail_streak += 1
            if self.fail_streak >= 20 and not self._warned:
                self._warned = True
                print("[mycelium] WARNING: 20 consecutive packets failed to "
                      "decode -- is the connection encrypted (online-mode "
                      "server) or is --blockdata the wrong table for this "
                      f"server? last error: {exc}", file=sys.stderr)
            return []
        self.tl.decode_ok += 1
        self.fail_streak = 0
        before = len(self.tl.changes.get(tick, ()))
        self.tl.apply(tick, changes)
        after = self.tl.changes.get(tick, [])
        recorded = after[before:]
        if recorded:
            # HIT lines go out the moment the evidence arrives, not at the
            # next flush: a packet that changed the timeline can complete
            # coverpoints, so check (and print) them right now
            self._log_new_hits(tick)
        out = []
        for pos, old_val, new_val in recorded:
            name, _v = state_value(self.tl.world[pos][2], self.table)
            out.append((pos, old_val, new_val, name))
        return out

    def _log_new_hits(self, tick):
        """Rebuild the report and log + print newly-hit coverpoints
        immediately. Called from add() on every packet that changed the
        timeline, so HIT lines appear in the terminal at interception time
        instead of with the periodic status message. Costs one report
        rebuild per changing packet -- negligible for normal circuits."""
        report = build_report(self.circuit, self.tl, max(1, tick))
        new = hit_signatures(report) - self.seen
        if new:
            self.seen |= new
            append_hits(self.hitlog_path, new, tick, self.clock)
            self.since_flush |= new
        return sorted(new)

    def flush(self):
        """Rebuild the report and write it atomically. HIT lines are already
        logged by add() as the evidence arrives; returns
        (report, hits since the previous flush) purely for the status-line
        "+N new hit(s)" count."""
        now = self.clock()
        total_ticks = max(1, int((now - self.start) * TICKS_PER_SECOND))
        report = build_report(self.circuit, self.tl, total_ticks)
        report["meta"]["live"] = {
            "started": _iso(self.start),
            "last_update": _iso(now),
            "updates": self.updates + 1,
            "packets_ok": self.tl.decode_ok,
            "packets_failed": self.tl.decode_fail,
        }
        if self.lineage_sha:
            report["meta"]["ril_sha"] = self.lineage_sha
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.out_path.with_name(self.out_path.name + ".tmp")
        tmp.write_text(json.dumps(report, indent=2))
        tmp.replace(self.out_path)
        self.updates += 1
        new = sorted(self.since_flush)
        self.since_flush = set()
        return report, new


def _flush_line(report, collector, hits):
    s = report["summary"]
    d = report["decode_stats"]
    return (f"[{_iso(collector.clock())}] tick "
            f"{report['meta']['total_ticks']}: edges {s['toggle_coverage']}, "
            f"expr {s['expression_points_covered']} nodes / "
            f"{s['expression_cases_hit']} cases, packets {d['packet_ok']} ok "
            f"/ {d['packet_failures']} failed"
            + (f", +{len(hits)} new hit(s)" if hits else ""))


def run_live(circuit, table, source, out_path, hitlog_path,
             flush_interval=10.0, seconds=None, packet_ids="auto",
             section_layout="auto", lineage_sha=None, status=print,
             clock=time.time, no_traffic_after=15.0, debug_updates=False):
    """The live loop: drain `source.events()`, refresh the report every
    flush_interval seconds, stop after `seconds` (or on Ctrl-C).

    `no_traffic_after`: after this many seconds with zero captured
    packets, warn loudly once -- a silent listener is indistinguishable
    from a broken one unless we say so."""
    collector = LiveCollector(
        circuit, table, out_path, hitlog_path,
        packet_ids=packet_ids, section_layout=section_layout,
        lineage_sha=lineage_sha, clock=clock)
    describe = getattr(source, "describe", lambda: "packets")
    status(f"[mycelium] listening on {describe()}: report -> {out_path}, "
           f"hits -> {hitlog_path}, flush every {flush_interval:g}s "
           "(Ctrl-C to stop)")
    session_line(
        hitlog_path,
        f"session start: mycelium live on {describe()}, flush every "
        f"{flush_interval:g}s, circuit {getattr(circuit, 'name', '?')}"
        + (f", ril_sha {lineage_sha}" if lineage_sha else ""), clock)
    report, hits = collector.flush()
    status(_flush_line(report, collector, hits))
    warned_no_traffic = False

    def warn_if_silent():
        nonlocal warned_no_traffic
        if (not warned_no_traffic and no_traffic_after is not None
                and clock() - collector.start >= no_traffic_after
                and collector.tl.decode_ok + collector.tl.decode_fail == 0):
            warned_no_traffic = True
            stats = getattr(source, "stats", None) or {}
            recs, segs = stats.get("pcap_records", 0), stats.get("segments", 0)
            if recs and not segs:
                wire = (f" Capture stats: {recs} packet(s) DID arrive on "
                        f"this interface (linktype {stats.get('linktype')}), "
                        "but none parsed as TCP/IPv4 -- IPv6 traffic is "
                        "not supported (the server must be reachable over "
                        "IPv4); otherwise this is a parser bug, please "
                        "report it. 'mycelium doctor' pinpoints which")
            elif not recs:
                wire = " Capture stats: 0 packets on this interface."
            else:
                wire = ""
            status(f"[mycelium] WARNING: no packets captured on "
                   f"{describe()} after {no_traffic_after:g}s. If the "
                   "client has not connected yet, this is expected -- "
                   "otherwise: (1) the client must connect AFTER 'mycelium "
                   "live' starts, since the login handshake has to be "
                   "captured to unwrap play packets; (2) --server/--port "
                   "must match how the client actually connects (a remote "
                   "server's traffic never appears on lo0 -- use "
                   "--server and --iface)." + wire)

    deadline = clock() + seconds if seconds else None
    next_flush = clock() + flush_interval
    try:
        for ev in source.events():
            if ev[0] == "timeout":
                kind = "timeout"
            else:
                _elapsed, kind, _data = ev
            if kind == "meta":
                status(f"[mycelium] {_data}")
                continue
            if kind == "frame":
                recorded = collector.add(ev[0], ev[2])
                redstone = [r for r in recorded if is_redstone(r[3])]
                if redstone:
                    append_updates(collector.hitlog_path, [
                        (max(0, int(ev[0] * TICKS_PER_SECOND)), pos, name, old, new)
                        for pos, old, new, name in redstone], clock,
                        echo=debug_updates)
            now = clock()
            if now >= next_flush or (deadline is not None
                                     and now >= deadline):
                report, hits = collector.flush()
                status(_flush_line(report, collector, hits))
                warn_if_silent()
                next_flush = now + flush_interval
                if deadline is not None and now >= deadline:
                    break
    except KeyboardInterrupt:
        status("[mycelium] interrupted")
    finally:
        close = getattr(source, "close", None)
        if close:
            close()
    report, hits = collector.flush()
    warn_if_silent()
    zero = collector.tl.decode_ok + collector.tl.decode_fail == 0
    status(f"[mycelium] stopped: {collector.updates} report update(s), "
           f"{collector.tl.decode_ok} packet(s) decoded, "
           f"{collector.tl.decode_fail} failed, {len(collector.seen)} "
           "hit(s) in the log"
           + (" -- NO PACKETS WERE CAPTURED" if zero else ""))
    session_line(
        hitlog_path,
        f"session end: {collector.updates} report update(s), "
        f"{collector.tl.decode_ok} packet(s) decoded, "
        f"{collector.tl.decode_fail} failed, {len(collector.seen)} hit(s)",
        clock)
    return report
