"""Coverage engine: reconstruct per-tick world state from the packet stream,
match it to RIL circuit nodes by position, compute toggle / expression /
comparator / update-order coverage.

Glitch suppression (two independent mechanisms, both optional):
  * settle guard (default ON): transitions caused by unsynchronized driver
    paths -- an output that briefly violates its settled value before
    bouncing back -- are excluded from coverage evidence and logged in
    `glitch_suppression.suppressed` instead of silently vanishing.
  * clock sync (opt-in `--clock-sync`): only transitions at world-clock
    epoch boundaries (set_time packet ticks) count; useful for clocked
    circuits whose stimulus changes on clock edges.
"""
import hashlib
import json
from collections import defaultdict
from itertools import permutations
from math import factorial

from .flashback import read_varint


def _cycle_nodes(circuit):
    """Nodes sitting on a cycle in the driver graph (signal flow driver ->
    component): a node is in the set iff following driver links from it can
    return to it (self-loops included). Order points at acyclic nodes
    collapse to one class (spec.py); cycle-touched points keep theirs
    pending enumeration."""
    adj = {name: sorted({d for d, _ss in comp.inputs
                         if d in circuit.components})
           for name, comp in circuit.components.items()}
    in_cycle = set()
    for start in adj:
        seen = set()
        stack = list(adj[start])
        while stack:
            w = stack.pop()
            if w == start:
                in_cycle.add(start)
                break
            if w in seen:
                continue
            seen.add(w)
            stack.extend(adj.get(w, ()))
    return in_cycle

# coverage property per block name (MVP: redstone-relevant blocks)
COV_PROP = {
    "minecraft:redstone_wire": ("power", int),
    "minecraft:redstone_torch": ("lit", bool),
    "minecraft:soul_torch": ("lit", bool),
    "minecraft:redstone_wall_torch": ("lit", bool),
    "minecraft:redstone_lamp": ("lit", bool),
    "minecraft:lever": ("powered", bool),
    "minecraft:button": ("powered", bool),
    "minecraft:pressure_plate": ("powered", bool),
    "minecraft:repeater": ("powered", bool),
    "minecraft:comparator": ("powered", bool),
    "minecraft:observer": ("powered", bool),
    "minecraft:target": ("power", int),
    "minecraft:daylight_detector": ("power", int),
    "minecraft:tripwire": ("powered", bool),
    "minecraft:tripwire_hook": ("powered", bool),
    "minecraft:lightning_rod": ("powered", bool),
    "minecraft:note_block": ("powered", bool),
}
# RIL component type -> expected block name (for position matching)
TYPE_TO_BLOCK = {
    "wire": "minecraft:redstone_wire",
    "torch": "minecraft:redstone_torch",
    "lamp": "minecraft:redstone_lamp",
    "lever": "minecraft:lever",
    "button": "minecraft:button",
    "pressure_plate": "minecraft:pressure_plate",
    "repeater": "minecraft:repeater",
    "comparator": "minecraft:comparator",
    "trapdoor": "minecraft:trapdoor",
    "note_block": "minecraft:note_block",
}
# RIL types for which several block variants are equivalent builds: a wall
# torch IS a torch as far as coverage is concerned (same lit/unlit observable,
# same inverter role); flagging every realistic build's wall torches as type
# divergences is noise. A genuine divergence (RIL torch, build has a lamp)
# is still flagged.
TYPE_ALIASES = {
    "torch": {"minecraft:redstone_torch", "minecraft:redstone_wall_torch"},
}


def accepted_blocks(ctype):
    """Block names that satisfy a RIL component type (primary block plus
    alias variants). Returns None for untracked types (any block counts)."""
    block = TYPE_TO_BLOCK.get(ctype)
    if block is None:
        return None
    return TYPE_ALIASES.get(ctype, {block})


def ril_expected_types(circuit):
    """pos -> set of acceptable block names, derived from the RIL's component
    types (alias variants included). Fed to WorldTimeline so type-divergence
    flagging treats equivalent builds (wall torch vs torch) as matches."""
    expected = {}
    for comp in circuit.components.values():
        blocks = accepted_blocks(comp.ctype)
        if blocks:
            for loc in comp.locs:
                expected.setdefault(loc, set()).update(blocks)
    return expected


def state_value(state_id, table):
    """Return (block_name, coverage_value) or (None, None) if unknown/not tracked."""
    st = table.get("block_states", {}).get(str(state_id))
    if not st:
        return None, None
    name = st["name"]
    if name not in COV_PROP:
        return name, None
    prop, cast = COV_PROP[name]
    raw = st.get("props", {}).get(prop)
    if raw is None:
        return name, None
    try:
        if cast is bool:
            # block state props arrive as strings: "false" must be False,
            # not bool("false") == True
            return name, (raw if isinstance(raw, bool) else str(raw).lower() == "true")
        return name, cast(raw)
    except (TypeError, ValueError):
        return name, None


def tp_command(locs, style="vanilla"):
    """Minecraft /tp command to the center of the component's first block.

    style "vanilla": ``/tp @s x y z`` -- valid when a player runs it in chat
    on a vanilla server/client (1.21.8 included).
    style "mchprs":  ``/tp x y z`` -- MCHPRS's teleport command parses bare
    coordinates or ~ offsets only (crates/core/src/plot/commands.rs,
    parse_relative_coord); a selector like @s fails with "Unable to parse x
    coordinate!".

    Returns None when the component has no known positions (no Loc comment).
    """
    if not locs:
        return None
    x, y, z = locs[0]
    coords = f"{x + 0.5:.1f} {y + 0.5:.1f} {z + 0.5:.1f}"
    return f"/tp {coords}" if style == "mchprs" else f"/tp @s {coords}"


def detect_tp_style(circuit):
    """Circuits dumped from MCHPRS (redpiler dumps / backend_circuit blocks)
    live in an MCHPRS world, so their tp commands should use MCHPRS syntax;
    anything else defaults to vanilla."""
    hints = f"{circuit.backend or ''} {circuit.name or ''}".lower()
    return "mchprs" if ("redpiler" in hints or "mchprs" in hints) else "vanilla"


def is_active(value):
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value > 0
    return bool(value)


class WorldTimeline:
    """Reconstructed world state + change log, bucketed by replay tick."""

    def __init__(self, table, expected_types=None):
        self.table = table
        self.world = {}                      # pos -> (name, value, state_id)
        self.changes = defaultdict(list)     # tick -> [(pos, old_value, new_value)]
        self.decode_ok = 0
        self.decode_fail = 0
        self.decode_skipped = 0     # non-block packets, intentionally not decoded
        # pos -> expected block name(s) from the RIL (component type); a
        # packet whose block differs is a type mismatch (e.g. RIL "torch"
        # vs the build's wall torch) -- still applied, but flagged
        self.expected_types = expected_types or {}
        self.type_mismatches = 0
        self.mismatch_positions = {}  # pos -> observed block name
        # pos -> INFERRED pre-recording value. The first packet for a position
        # is itself a transition (the server only sends block updates when
        # state changes), so the pre-recording value is NOT the first-seen
        # one: for binary observables (torch lit, lever powered, lamp lit) it
        # can only be the complement -- inferred here. For multi-level values
        # (wire strength) the origin is unknowable: baseline stays None and
        # no synthetic pre-state is invented. Decoding the replay's initial
        # snapshot (skipped in the MVP) would give exact baselines and
        # supersede this inference.
        self.baseline = {}
        self.first_seen = {}  # pos -> value carried by the first packet seen
        self.unknown_states = 0
        self.be_data_events = 0

    def apply(self, tick, changes):
        """Record world changes. Packets at positions with a known RIL
        component type whose block differs are still applied (the event is
        real) but counted as type mismatches and tracked per-position so
        reports can flag RIL/world divergence."""
        for entry in changes:
            if isinstance(entry, tuple) and entry and entry[0] == "BE_DATA":
                self.be_data_events += 1
                continue
            pos, state_id = entry
            name, value = state_value(state_id, self.table)
            if name is None:
                if value is None and name is None:
                    self.unknown_states += 1
                continue
            expected = self.expected_types.get(pos)
            if expected is not None and name not in expected:
                self.type_mismatches += 1
                self.mismatch_positions.setdefault(pos, name)
            old = self.world.get(pos)
            self.world[pos] = (name, value, state_id)
            old_val = old[1] if old else None
            if old_val != value:
                self.changes[tick].append((pos, old_val, value))
            if old is None:
                # first packet at this position: a transition FROM an unknown
                # pre-recording state -- infer the complement for binaries
                self.first_seen[pos] = value
                self.baseline[pos] = (not value) if isinstance(value, bool) else None


def _driver_names(comp):
    """Distinct driver component names feeding this component (main inputs
    and comparator side inputs)."""
    out, seen = [], set()
    for d, _ss in list(comp.inputs) + list(comp.side_inputs):
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def component_depths(circuit):
    """Longest-path hop depth of each component from the primary inputs.

    depth(source) = 0; depth(c) = 1 + max(depth(d) for d in drivers).
    Computed by bounded relaxation so cyclic topologies (torch loops)
    terminate: depths are capped at len(order)+1 hops. The settle guard
    uses depths to estimate the driver path-skew window: drivers of a
    component can change up to ~max-driver-depth ticks apart when the
    upstream paths differ in length."""
    names = list(circuit.order)
    drivers = {n: _driver_names(circuit.components[n]) for n in names}
    depth = {n: 0 for n in names}
    cap = len(names) + 1
    for _ in range(cap + 1):
        changed = False
        for n in names:
            ds = [depth[d] for d in drivers[n] if d in depth]
            if not ds:
                continue
            want = min(max(ds) + 1, cap)
            if want > depth[n]:
                depth[n] = want
                changed = True
        if not changed:
            break
    return depth


def _real_transition_ticks(tl, comp, cache=None):
    """Ticks at which any of comp's positions had a PROVEN transition (old
    value known). First-seen packets (old=None) do not open a window: the
    pre-recording state is unknown, so glitch timing relative to them is
    undecidable."""
    if cache is not None and comp.name in cache:
        return cache[comp.name]
    locs = set(comp.locs)
    ticks = sorted({tick for tick, chlist in tl.changes.items()
                    for p, old, _new in chlist
                    if p in locs and old is not None})
    if cache is not None:
        cache[comp.name] = ticks
    return ticks


def settle_windows(circuit, tl, k_override=None):
    """Per-component glitch windows from the RIL topology (settle guard).

    For each component c: K_c = max hop-depth among its drivers
    (k_override forces a uniform K for every component). A transition
    observed at c at tick t is SUSPECT when any driver had a proven
    transition at t_d with 0 < t - t_d <= K_c -- the driver vector feeding
    c may still be propagating (path-length skew between drivers, the
    classic unsynchronized-gate glitch). Suspect ticks alone do NOT
    suppress evidence: a suspect transition only counts as a glitch when
    it is a transient excursion (see _glitch_spikes), so genuine
    sequential driver changes and persistent state changes survive.

    Returns {cname: {"K": int, "drivers": [names], "suspect": set[tick]}}.
    """
    depth = component_depths(circuit)
    drv_cache = {}
    windows = {}
    for cname in circuit.order:
        comp = circuit.components[cname]
        drivers = [d for d in _driver_names(comp) if d in circuit.components]
        k = k_override if k_override is not None else max(
            (depth[d] for d in drivers), default=0)
        suspect = set()
        if k > 0:
            for d in drivers:
                for td in _real_transition_ticks(
                        tl, circuit.components[d], drv_cache):
                    for t in range(td + 1, td + k + 1):
                        suspect.add(t)
        windows[cname] = {"K": k, "drivers": drivers, "suspect": suspect}
    return windows


def _glitch_spikes(seq, suspect, k):
    """Indices i into a deduplicated [(tick, value)] sequence whose sample
    is a transient glitch excursion.

    A spike requires BOTH:
      1. the settle window is active at tick_i (tick_i in `suspect`), and
      2. the sample is transient: the NEXT sample reverts to the previous
         sample's value within K+1 ticks.
    The first sample (inferred baseline) and trailing samples (no revert
    observed -- the value persisted to the end of the replay) are never
    spikes: a change that is not shown bouncing back within the guard
    bound counts as real. K<=0 or an empty suspect set disables the check.
    """
    if not suspect or k <= 0:
        return set()
    spikes = set()
    for i in range(1, len(seq) - 1):
        t_i, v_i = seq[i]
        if t_i not in suspect:
            continue
        t_next, v_next = seq[i + 1]
        v_prev = seq[i - 1][1]
        if v_next == v_prev and (t_next - t_i) <= k + 1:
            spikes.add(i)
    return spikes


def scan_clock_ticks(events, table):
    """Replay ticks carrying a minecraft:set_time packet, for --clock-sync.

    Detection: a frame whose leading VarInt equals the set_time packet id
    from the blockdata table, followed by exactly one or two more VarInts
    (time, plus clock id on protocols that carry one) that consume the
    frame exactly. Frames stored WITHOUT a leading packet id (body-only
    recordings) are indistinguishable from other short packets and are
    NOT detected -- clock sync then reports no clock events rather than
    guessing. False-positive risk is bounded: a non-set_time frame would
    have to start with the set_time id and be 2-3 small varints long.

    Returns a sorted list of unique ticks."""
    st_id = (table.get("packet_ids") or {}).get("minecraft:set_time")
    if st_id is None:
        return []
    ticks = set()
    for tick, kind, payload in events:
        if kind != "packet" or not payload:
            continue
        try:
            pid, pos = read_varint(payload, 0)
        except ValueError:
            continue
        if pid != st_id:
            continue
        try:
            _time, pos = read_varint(payload, pos)
        except ValueError:
            continue
        if pos == len(payload):
            ticks.add(tick)
            continue
        try:  # protocol generations that append a clock id
            _cid, pos2 = read_varint(payload, pos)
            if pos2 == len(payload):
                ticks.add(tick)
        except ValueError:
            pass
    return sorted(ticks)


def _projected_value(comp, value):
    """Project a raw block-state value to the component's observable value:
    a torch's `lit` flag IS its output state (lit = emitting power, unlit =
    extinguished -- a torch inverts its INPUT, not its own output), wires
    carry their raw strength; everything else is binary on/off. This matches
    the RIL's own convention: redpiler dumps a torch as its lit flag."""
    if value is None:
        return None
    block = TYPE_TO_BLOCK.get(comp.ctype)
    if block in ("minecraft:redstone_torch", "minecraft:redstone_wall_torch"):
        return value
    if block == "minecraft:redstone_wire":
        return value if isinstance(value, int) else (1 if is_active(value) else 0)
    return is_active(value)


def _value_sequence(comp, tl, positions, clock_keep=None):
    """The component's observable value sequence over the run:
    [(tick, value), ...] with tick -1 for the (inferred) pre-recording
    baseline. Consecutive entries with equal values collapse (no edge).
    Only PROVEN transitions belong here: extra/estimated values widen the
    expected ladder in _edge_coverage but never create hit edges.

    clock_keep: when not None (clock sync active), observed transitions at
    ticks outside the keep-set are dropped -- the inferred baseline (-1)
    is never dropped."""
    locs = set(comp.locs)
    events = []  # (tick, value)
    for tick in sorted(tl.changes):
        if clock_keep is not None and tick not in clock_keep:
            continue
        for pos, _old, new in tl.changes[tick]:
            if pos in locs and new is not None:
                events.append((tick, _projected_value(comp, new)))
    # baseline: inferred pre-recording value per position (complement of the
    # first-seen packet for binary observables; None where unknowable)
    for loc in sorted(comp.locs):
        if loc in tl.baseline and tl.baseline[loc] is not None:
            events.append((-1, _projected_value(comp, tl.baseline[loc])))
    events.sort(key=lambda e: (e[0], str(e[1])))
    seq = []
    for tick, v in events:
        if seq and seq[-1][1] == v:
            continue  # no change: no edge
        seq.append((tick, v))
    return seq


def _edge_coverage(seq, extra=()):
    """Expected and hit edges from a value sequence.

    An edge is (from_value, to_value) between consecutive DISTINCT values in
    the sequence. HIT edges come only from `seq` -- transitions proven by
    consecutive packet events. `extra` values (states seen at type-mismatched
    positions, the settled final state) widen the EXPECTED ladder but never
    create hit edges of their own.

    The expected set: for every pair of adjacent distinct values (lo, hi) in
    the value ladder, BOTH directions are expected -- rising (lo->hi) and
    falling (hi->lo). This includes the step between the lowest observed
    value and the next one up even if the higher value was only ever seen
    once (e.g. a lever flipped on but never off): the component must be
    shown returning, not just leaving. This is the pragmatic stand-in for
    "all strengths the drivers can generate" until driver-capability
    analysis lands."""
    def _sort_key(v):
        # ints (wire strengths) sort numerically first; booleans next
        # (False < True); anything else by str
        if isinstance(v, bool):
            return (1, int(v), "")
        if isinstance(v, int):
            return (0, v, "")
        return (2, 0, str(v))
    ladder = {v for _t, v in seq} | {v for v in extra if v is not None}
    distinct = sorted(ladder, key=_sort_key)
    expected = set()
    for lo, hi in zip(distinct, distinct[1:]):
        expected.add((lo, hi))
        expected.add((hi, lo))
    # single-value ladder: the component was only ever seen at one value;
    # expect both directions FROM it (it must be shown leaving and -- if it
    # leaves -- returning). An unobserved component has no ladder at all.
    if len(distinct) == 1:
        v = distinct[0]
        if isinstance(v, bool):
            other = not v
        elif isinstance(v, int):
            # adjacent rung of the strength ladder (clamped to 0..15)
            other = v - 1 if v > 0 else v + 1
        else:
            other = v
        if other != v:
            expected.add((v, other))
            expected.add((other, v))
    hit = set()
    for (_t1, v1), (_t2, v2) in zip(seq, seq[1:]):
        if v1 != v2:
            hit.add((v1, v2))
    return (sorted(expected, key=_sort_key),
            sorted(hit & expected, key=_sort_key))


def _unobserved_expected_edges(comp):
    """Expected toggle edges for a component that never emitted a packet.

    Coverage answers "how much of this circuit have I tested?" -- an
    unobserved node is UNTESTED, not exempt: it stays in the denominator.
    A binary component is expected to be shown leaving and returning from
    its state (both directions from either value give the same 2-edge set,
    so the RIL's initial value doesn't matter). A wire is expected to
    traverse the adjacent strength rungs around its RIL-declared power.
    Components with no tracked observable (trapdoor, note block, ...) or no
    parseable RIL value contribute nothing -- there is no defensible
    expectation to state for them."""
    block = TYPE_TO_BLOCK.get(comp.ctype)
    if block is None or block not in COV_PROP:
        return []
    _prop, cast = COV_PROP[block]
    if cast is bool:
        return [(False, True), (True, False)]
    raw = comp.scalars[0] if comp.scalars else None
    try:
        v = int(str(raw).strip())
    except (TypeError, ValueError):
        return []
    v = max(0, min(15, v))
    other = v - 1 if v > 0 else v + 1
    return [(v, other), (other, v)]


def _driver_output(comp, value):
    """Project an observed block-state value to the component's OUTPUT being
    active. A torch's `lit` flag IS its output: lit=true -> the torch emits
    power; lit=false -> extinguished, emitting nothing (a torch inverts its
    INPUT -- a powered input quenches it -- but the flag itself is the output
    state, matching the RIL dump). Everything else: active == is_active(value)."""
    if value is None:
        return False
    block = TYPE_TO_BLOCK.get(comp.ctype)
    if block in ("minecraft:redstone_torch", "minecraft:redstone_wall_torch"):
        return value
    return is_active(value)


def _comp_history(tl, comp):
    """sorted [(tick, value)] of observed transitions at a component's positions."""
    locs = set(comp.locs)
    hist = []
    for tick in sorted(tl.changes):
        for p, _o, n in tl.changes[tick]:
            if p in locs and n is not None:
                hist.append((tick, n))
    return hist


def _value_at(hist, tick, tl, comp):
    """Last observed value at or before `tick`; before the first change (and
    for tick < 0) the inferred pre-recording baseline -- NOT the final world
    snapshot, which reflects post-recording circuit changes."""
    if tick < 0:
        for loc in comp.locs:
            if loc in tl.baseline and tl.baseline[loc] is not None:
                return tl.baseline[loc]
        return None
    v = None
    for t, val in hist:
        if t <= tick:
            v = val
        else:
            break
    if v is None:
        # no change yet by this tick: the component still held its
        # (inferred) pre-recording value
        for loc in comp.locs:
            if loc in tl.baseline and tl.baseline[loc] is not None:
                return tl.baseline[loc]
    return v


def _eval_ticks(histories):
    return sorted({t for h in histories for t, _ in h} | {-1})


def _strength(comp, value):
    """Signal strength a driver contributes, or None if undecidable.

    Wire dust carries its power; simple components are 15 when on. A
    comparator-fed driver is undecidable from block states alone (its output
    strength is computed, not stored in the block state).
    """
    if value is None:
        return None
    if comp.ctype == "comparator":
        return None
    if comp.ctype == "wire":
        return int(value)
    return 15 if value else 0


def build_comparator_points(circuit, tl, style="vanilla", windows=None,
                            clock_keep=None, glitch_log=None):
    """ORE-agreed comparator input conditions:
    A (=,!=) B, A (>,<=) B, A (=,!=) 0, B (=,!=) 0 -- A = base (front) inputs,
    B = side inputs. A condition is covered when both of its outcomes have
    been observed at tick boundaries.

    Glitch suppression: boundary samples dropped by the clock filter, and
    transient A/B-combo excursions inside the settle window (same rule as
    toggle coverage), are excluded from outcome evidence and logged."""
    points = []
    for cname in circuit.order:
        comp = circuit.components[cname]
        if comp.ctype != "comparator":
            continue
        mode = comp.scalars[0] if comp.scalars else None
        win = (windows or {}).get(cname)
        k = win["K"] if win else 0
        suspect = win["suspect"] if win else frozenset()

        def drivers(group):
            out = []
            for d, _ss in group:
                dcomp = circuit.components.get(d)
                if dcomp is not None:
                    out.append((dcomp, _comp_history(tl, dcomp)))
            return out

        ds_a, ds_b = drivers(comp.inputs), drivers(comp.side_inputs)

        def combo(ds, tick):
            best = None
            for dcomp, h in ds:
                s = _strength(dcomp, _value_at(h, tick, tl, dcomp))
                if s is not None and (best is None or s > best):
                    best = s
            return best

        # collect deduplicated (tick, (a, b)) samples, clock-filtered
        combo_seq = []
        for tick in _eval_ticks([h for _c, h in ds_a + ds_b]):
            a, b = combo(ds_a, tick), combo(ds_b, tick)
            if a is None or b is None:
                continue
            if clock_keep is not None and tick >= 0 and tick not in clock_keep:
                if glitch_log is not None:
                    glitch_log.append({
                        "node": cname, "tick": tick, "stage": "comparator",
                        "reasons": ["clock"], "value": [a, b], "K": k,
                        "drivers": win["drivers"] if win else [],
                    })
                continue
            if combo_seq and combo_seq[-1][1] == (a, b):
                continue
            combo_seq.append((tick, (a, b)))
        for i in sorted(_glitch_spikes(combo_seq, suspect, k), reverse=True):
            t_i, v_i = combo_seq[i]
            if glitch_log is not None:
                glitch_log.append({
                    "node": cname, "tick": t_i, "stage": "comparator",
                    "reasons": ["settle-excursion"], "value": list(v_i),
                    "K": k, "drivers": win["drivers"] if win else [],
                })
            combo_seq.pop(i)
        outcomes = {"a_eq_b": set(), "a_gt_b": set(), "a_zero": set(), "b_zero": set()}
        for _tick, (a, b) in combo_seq:
            outcomes["a_eq_b"].add("eq" if a == b else "neq")
            outcomes["a_gt_b"].add("gt" if a > b else "lte")
            outcomes["a_zero"].add("zero" if a == 0 else "nonzero")
            outcomes["b_zero"].add("zero" if b == 0 else "nonzero")
        full = {
            "a_eq_b": {"eq", "neq"},
            "a_gt_b": {"gt", "lte"},
            "a_zero": {"zero", "nonzero"},
            "b_zero": {"zero", "nonzero"},
        }
        for key, expected in full.items():
            obs = outcomes[key]
            points.append({
                "id": f"cmp:{cname}:{key}",
                "node": cname,
                "condition": key,
                "mode": mode,
                "observed": sorted(obs),
                "covered": expected <= obs,
                "tp_command": tp_command(comp.locs, style),
                "note": "A/B strengths from wire power where available; "
                        "comparator-fed drivers are undecidable (output strength "
                        "is not in the block state)",
            })
    return points


def build_expression_points(circuit, tl, style="vanilla", windows=None,
                            clock_keep=None, glitch_log=None):
    """Expression coverage (ORE): input-case coverage for multi-input merge
    nodes. For N inputs the canonical cases are all-zero plus each
    single-input-high; for a 3-input primitive OR gate that is (0,0,0),
    (1,0,0), (0,1,0), (0,0,1). Vectors are evaluated at tick boundaries from
    observed driver states (on/off projection of strength).

    Comparators are excluded: their expression coverage is the set of ORE
    condition groups built by build_comparator_points().

    Glitch suppression: boundary samples dropped by the clock filter, and
    transient driver-vector excursions inside the settle window (a vector
    that differs from its predecessor and reverts to it within K+1 ticks),
    are excluded from case evidence and logged in glitch_log."""
    points = []
    for cname in circuit.order:
        comp = circuit.components[cname]
        if comp.ctype == "comparator":
            continue  # comparators are covered by comparator condition points
        if len(comp.inputs) < 2:
            continue
        seen = set()
        ds = []
        for d, _ss in comp.inputs:
            if d in seen:
                continue
            dcomp = circuit.components.get(d)
            if dcomp is None:
                continue
            seen.add(d)
            ds.append((d, dcomp, _comp_history(tl, dcomp)))
        if len(ds) < 2:
            continue
        n = len(ds)
        win = (windows or {}).get(cname)
        k = win["K"] if win else 0
        suspect = win["suspect"] if win else frozenset()
        expected = {(0,) * n} | {
            tuple(1 if j == i else 0 for j in range(n)) for i in range(n)
        }
        last_known = {}  # driver name -> last observed raw value
        vec_seq = []  # [(tick, vec)] deduplicated, clock-filtered
        for tick in _eval_ticks([h for _d, _c, h in ds]):
            vec = []
            for _d, dcomp, h in ds:
                v = _value_at(h, tick, tl, dcomp)
                if v is not None:
                    last_known[_d] = v
                v = last_known.get(_d)
                if v is None:
                    vec = None
                    break
                vec.append(1 if _driver_output(dcomp, v) else 0)
            if vec is None:
                continue  # not every driver observed yet
            vec = tuple(vec)
            if clock_keep is not None and tick >= 0 and tick not in clock_keep:
                if glitch_log is not None:
                    glitch_log.append({
                        "node": cname, "tick": tick, "stage": "expression",
                        "reasons": ["clock"], "value": list(vec), "K": k,
                        "drivers": win["drivers"] if win else [],
                    })
                continue
            if vec_seq and vec_seq[-1][1] == vec:
                continue
            vec_seq.append((tick, vec))
        for i in sorted(_glitch_spikes(vec_seq, suspect, k), reverse=True):
            t_i, v_i = vec_seq[i]
            if glitch_log is not None:
                glitch_log.append({
                    "node": cname, "tick": t_i, "stage": "expression",
                    "reasons": ["settle-excursion"], "value": list(v_i),
                    "K": k, "drivers": win["drivers"] if win else [],
                })
            vec_seq.pop(i)
        hit = set()
        observed_vectors = set()
        for _tick, vec in vec_seq:
            observed_vectors.add(vec)
            if not any(vec):
                hit.add((0,) * n)
            for i in range(n):
                onehot = tuple(1 if j == i else 0 for j in range(n))
                if vec == onehot:
                    hit.add(onehot)
        points.append({
            "id": f"expr:{cname}",
            "node": cname,
            "inputs": [d for d, _c, _h in ds],
            "cases_expected": [list(c) for c in sorted(expected)],
            "cases_hit": [list(c) for c in sorted(hit & expected)],
            "cases_missing": [list(c) for c in sorted(expected - hit)],
            "covered": expected <= hit,
            "observed_vectors": [list(v) for v in sorted(observed_vectors)],
            "tp_command": tp_command(comp.locs, style),
        })
    return points


def _component_structure(circuit, comp):
    """Structural identity of a component, for cross-design merge carryover.

    Node ids are per-dump: the same physical torch is %1 in one RIL revision
    and %3 in the next. Coverage may only carry over between designs when two
    components are the SAME logical element -- same type, same positions, and
    exactly the same drivers, with each driver resolved to its position (ids
    are meaningless across revisions). Scalars (e.g. a lamp's dumped initial
    state) are deliberately NOT part of the identity: the same lamp dumped
    lit vs unlit is still the same component for carryover purposes.

    Returns (sig, drivers_resolved). sig is None when a driver cannot be
    resolved against the RIL (malformed input), which makes the component
    unverifiable and blocks cross-design carryover."""
    entries = []
    for d, ss in list(comp.inputs) + [(d, s) for d, s in comp.side_inputs]:
        dcomp = circuit.components.get(d)
        if dcomp is None:
            return None, None
        entries.append((dcomp.ctype, sorted(dcomp.locs), ss, d))
    entries.sort(key=lambda e: (e[0], [list(l) for l in e[1]], e[2], e[3]))
    canon = json.dumps({
        "type": comp.ctype,
        "locs": sorted([list(l) for l in comp.locs]),
        "drivers": [[e[0], [list(l) for l in e[1]], e[2]] for e in entries],
    }, sort_keys=True, separators=(",", ":"))
    sig = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
    resolved = [{"id": e[3], "type": e[0],
                 "locs": [list(l) for l in e[1]], "ss": e[2]} for e in entries]
    return sig, resolved


def build_report(circuit, timeline, total_ticks, tp_style="auto",
                 clock_ticks=None, settle_guard="auto", waivers=None):
    # The timeline is shared across components, so per-component block
    # filtering happens here: re-apply would be wrong (world state would be
    # rebuilt per component). Instead the CLI applies everything and we flag
    # positions where the observed block type diverges from the RIL's.
    tl = timeline
    style = tp_style if tp_style in ("vanilla", "mchprs") else detect_tp_style(circuit)
    comp_cov = {}
    glitch_log = []

    # ---- glitch suppression configuration ----
    # settle guard: "auto"/True -> RIL-derived per-node K; "off"/False ->
    # disabled; int -> uniform K override for every node (checked first:
    # 0 == False would otherwise hit the disabled branch).
    if isinstance(settle_guard, int) and not isinstance(settle_guard, bool):
        sg_enabled, k_override = True, int(settle_guard)
    elif settle_guard in ("auto", True):
        sg_enabled, k_override = True, None
    elif settle_guard in ("off", False):
        sg_enabled, k_override = False, None
    else:
        sg_enabled, k_override = True, int(settle_guard)
    windows = settle_windows(circuit, tl, k_override) if sg_enabled else None
    # clock sync: clock_ticks None -> feature off; a list -> on, with the
    # recorded set_time ticks (empty list = requested but no clock events:
    # inactive, reported in the section)
    clock_active = bool(clock_ticks)
    clock_keep = ({b for b in clock_ticks} | {b + 1 for b in clock_ticks}
                  if clock_active else None)

    for cname in circuit.order:
        comp = circuit.components[cname]
        block = TYPE_TO_BLOCK.get(comp.ctype)
        accepted = accepted_blocks(comp.ctype)
        locs = set(comp.locs)
        positions = [
            loc for loc in comp.locs
            if (st := tl.world.get(loc))
            and (accepted is None or st[0] in accepted
                 or loc in tl.mismatch_positions)
        ]
        win = (windows or {}).get(cname)
        k = win["K"] if win else 0
        suspect = win["suspect"] if win else frozenset()

        # edge-driven: only values that actually appeared in a packet
        # transition are recorded; every edge within a tick counts
        # (no per-tick sampling). Glitch-filtered: clock-dropped ticks are
        # excluded up front; settle-excursion samples are excluded below
        # (they need sequence neighbors to identify).
        seq = _value_sequence(comp, tl, positions, clock_keep=clock_keep)
        spike_idx = _glitch_spikes(seq, suspect, k)
        spike_ticks = set()
        for i in sorted(spike_idx):
            t_i, v_i = seq[i]
            spike_ticks.add(t_i)
            # clock-dropped ticks never reach here (filtered in
            # _value_sequence), so a spike is always a settle excursion
            glitch_log.append({
                "node": cname, "tick": t_i, "stage": "toggle",
                "reasons": ["settle-excursion"], "value": str(v_i), "K": k,
                "drivers": win["drivers"] if win else [],
            })
        if spike_idx:
            seq = [s for i, s in enumerate(seq) if i not in spike_idx]

        # clock-dropped transitions are logged too (one entry per component
        # per tick), so suppressed evidence is visible, not silent
        if clock_keep is not None:
            for tick in sorted(tl.changes):
                if tick in clock_keep:
                    continue
                logged = False
                for pos, _old, new in tl.changes[tick]:
                    if pos in locs and new is not None:
                        if not logged:
                            glitch_log.append({
                                "node": cname, "tick": tick,
                                "stage": "toggle", "reasons": ["clock"],
                                "value": str(_projected_value(comp, new)),
                                "K": k, "drivers": win["drivers"] if win else [],
                            })
                            logged = True
                        break

        observed = defaultdict(set)
        for tick, chlist in tl.changes.items():
            if clock_keep is not None and tick not in clock_keep:
                continue  # clock-dropped: not sampling-aligned evidence
            if tick in spike_ticks:
                continue  # transient glitch excursion
            for pos, _old, new in chlist:
                if pos in locs and new is not None:
                    observed[tick].add(new)
        baseline = None
        for loc in positions:
            baseline = tl.world[loc][1]  # settled (final) state
        if baseline is not None:
            observed[-1].add(baseline)
        values = set().union(*observed.values()) if observed else set()
        # for torch components, also fold in values observed at positions
        # whose block type differs from the RIL's (wall torch etc.): the
        # events are real, only the type label diverges
        for pos, observed_name in tl.mismatch_positions.items():
            if pos in locs and pos in tl.world:
                values.add(tl.world[pos][1])

        # ---- toggle coverage = rising/falling EDGES ----
        # Observable: the component's projected value sequence over the run
        # (torch lit flag IS the output; wires carry raw strength; everything
        # else binary on/off). A cover point is an edge between two
        # consecutive distinct values in that sequence. The pre-recording
        # baseline is inferred (complement of the first-seen packet for
        # binary blocks), so a component toggled exactly once still scores
        # the one edge it showed. Expected edges come from the value ladder
        # (the "possible strengths" idea deferred): every adjacent pair must
        # be traversed in BOTH directions.
        has_universe = block is not None
        status = (
            "no_loc" if not comp.locs
            else "observed" if positions
            else "unobserved"  # positions never seen in packets: candidate disconnected wire
        )
        expected_edges, hit_edges = _edge_coverage(seq, extra=values)
        if status == "unobserved":
            # untested != exempt: an unobserved node keeps its full expected
            # edge set in the denominator -- none of it can be hit, which is
            # exactly what "how much of this have I tested?" needs to show
            expected_edges = _unobserved_expected_edges(comp)
        holes = sorted(
            {e for e in expected_edges if e not in hit_edges}, key=str
        )
        # provenance: which tick(s) proved each hit edge, so a report can be
        # audited against the packet stream ("when did this edge happen?")
        edge_tick_map = defaultdict(list)
        for (_t1, v1), (t2, v2) in zip(seq, seq[1:]):
            if v1 != v2 and (v1, v2) in hit_edges:
                edge_tick_map[(v1, v2)].append(t2)
        # missing coverage = unhit edges, or positions never observed at all
        missing_coverage = bool(comp.locs) and (bool(holes) or not positions)

        # positions of this component where the stream showed a block that
        # is NOT an acceptable variant of the RIL type (wall torches are
        # aliases now; this flags genuine divergences only) -- coverage may
        # be understated because of it
        divergent = {
            p: tl.mismatch_positions[p]
            for p in comp.locs if p in tl.mismatch_positions
        }
        inferred_bases = any(
            p in tl.first_seen and tl.baseline.get(p) is not None
            for p in comp.locs
        )
        structure_sig, drivers_resolved = _component_structure(circuit, comp)
        comp_cov[cname] = {
            "type": comp.ctype,
            "locs": [list(l) for l in comp.locs],
            # structural identity for cross-design merges: two components in
            # different RIL revisions may accumulate coverage only when these
            # signatures match exactly (same type, locs, resolved drivers)
            "structure_sig": structure_sig,
            "drivers_resolved": drivers_resolved,
            "status": status,
            **({"baseline_inferred": True} if inferred_bases else {}),
            "block_mismatches": (
                {str(list(k)): v for k, v in sorted(divergent.items())}
            ) if divergent else None,
            "note": ("stream shows a different block type at this component's "
                     "position(s) than the RIL implies; events there were not "
                     "counted as coverage") if divergent else None,
            "missing_coverage": missing_coverage,
            # unconditional: /tp is a debugging aid for ANY component,
            # covered or not (None only when the RIL entry carries no Loc)
            "tp_command": tp_command(comp.locs, style),
            "observed_values": sorted((str(v) for v in
                                       {_projected_value(comp, v) for v in values}
                                       )) if has_universe else [],
            "value_ticks": {str(t): sorted(v, key=str) for t, v in sorted(observed.items())},
            **({"observed_strengths": sorted(values)}
               if block == "minecraft:redstone_wire" else {}),
            "edges_expected": [list(e) for e in expected_edges],
            "edges_hit": [list(e) for e in sorted(hit_edges)],
            "edges_hit_detail": [
                {"edge": list(e), "ticks": sorted(edge_tick_map[e])}
                for e in sorted(hit_edges)
            ],
            "holes": [list(e) for e in holes],
        }

    # positions seen in the packet stream (shared by the order-point and
    # alignment checks below)
    ril_locs = set()
    for comp in circuit.components.values():
        ril_locs.update(comp.locs)
    observed_positions = {
        p for changes in tl.changes.values() for p, _old, _new in changes
    }

    # ---- update-order observation points: equivalence classes ----
    # Superset model (see spec.py): every faithful backend processes a
    # tick's pending changes in SOME order; the packet stream shows net
    # per-tick state. Two orderings are equivalent when they produce
    # identical observables -- the equivalence CLASS is the coverage unit,
    # not the raw permutation. In an acyclic driver region the end-of-tick
    # state is the unique fixed point of the combinational logic, so every
    # ordering at the point is equivalent: ONE collapsed class, exercised
    # by any same-tick event with >=2 changed drivers. Points touching a
    # cycle (feedback) keep their classes pending enumeration -- verdict
    # "undetermined". The scheduler-policy axis (pending ticks vs update
    # cascades) is separate: backend waivers, not merge-order classes.
    cycle_nodes = _cycle_nodes(circuit)
    order_points = []
    for cname in circuit.order:
        comp = circuit.components[cname]
        driver_locs = {
            d: set(circuit.components[d].locs)
            for d, _ss in comp.inputs
            if d in circuit.components
        }
        if len(driver_locs) < 2:
            continue
        events = []
        # drivers whose positions never appeared in any packet: a simultaneous
        # change involving them is undetectable, which explains a 0/N order
        # summary on circuits that plainly exercise simultaneity
        drivers_unobserved = sorted(
            d for d, dlocs in driver_locs.items()
            if not any(p in observed_positions for p in dlocs)
        )
        for tick in sorted(tl.changes):
            # every recorded entry is a real state change AT that tick --
            # including a position's first-seen packet (old is None): the
            # server only sends block updates when a block CHANGED, so two
            # drivers whose first updates land on the same tick (recording
            # started mid-action) changed simultaneously like any other pair
            changed_drivers = [
                d for d, locs in driver_locs.items()
                if any(p in locs for p, _o, _ in tl.changes[tick])
            ]
            if len(changed_drivers) >= 2:
                target_changed = any(
                    p in comp.locs for p, _o, _ in tl.changes.get(tick, [])
                )
                events.append({
                    "tick": tick,
                    "simultaneous_drivers": changed_drivers,
                    "target_changed_same_tick": target_changed,
                })
        all_drivers = sorted(driver_locs)
        exercised_ticks = [e["tick"] for e in events]
        loop_sensitive = (cname in cycle_nodes
                          or any(d in cycle_nodes for d in all_drivers))
        if loop_sensitive:
            verdict = "undetermined"
            classes = []
            covered = False
            note = (
                "loop-sensitive node: feedback makes orderings "
                "observationally distinguishable; order classes are pending "
                "enumeration"
                + (f" -- {len(exercised_ticks)} same-tick event(s) already "
                   "observed" if exercised_ticks else "")
            )
        else:
            verdict = "collapsed"
            n = len(all_drivers)
            classes = [{
                "id": "C0",
                "ordering_count": factorial(n),
                "orderings": ([list(p) for p in permutations(all_drivers)]
                              if factorial(n) <= 24 else "all"),
                "exercised_ticks": exercised_ticks,
                "covered": bool(exercised_ticks),
            }]
            covered = bool(exercised_ticks)
            note = (
                f"acyclic driver region: all {n}! orderings of its drivers "
                "are observationally equivalent (end-of-tick state is the "
                "unique fixed point of the combinational logic), so the "
                "point collapses to one class"
                + (f" -- exercised at tick(s) {exercised_ticks}"
                   if exercised_ticks else
                   f" -- UNEXERCISED: flip >=2 of its {n} drivers on the "
                   "same tick at least once (the simultaneity window is "
                   "~50ms; driver path-length skew or server clocking can "
                   "produce it)")
            )
        order_points.append({
            "id": f"order:{cname}",
            "node": cname,
            "drivers": all_drivers,
            "drivers_unobserved": drivers_unobserved,
            "verdict": verdict,
            "classes": classes,
            "simultaneous_driver_ticks": exercised_ticks,
            "events": events,
            "covered": covered,
            "tp_command": None if covered else tp_command(comp.locs, style),
            "note": note,
        })

    # Position alignment check: if the replay never touches any RIL component
    # position, it was likely recorded in a different world/build than the RIL
    # describes (e.g. RIL dumped from an MCHPRS plot, replay recorded in
    # singleplayer). Surface it instead of silently reporting zero coverage.
    # A PARTIAL match is subtler and equally suspicious when the replay looks
    # like a full run: only some RIL positions landing on packet events can
    # mean the RIL's coordinate frame differs from the recorded world (the
    # builds merely overlap), which silently drops the other nodes -- the
    # unmatched nodes stay untested (their edges remain holes, their
    # expression/order cases unprovable), so a report over the matched
    # handful can read as disproportionately representative. Flag it.
    matched_locs = ril_locs & observed_positions
    partial_alignment_note = None
    if (ril_locs and observed_positions and matched_locs
            and len(matched_locs) < len(ril_locs)):
        partial_alignment_note = (
            f"only {len(matched_locs)}/{len(ril_locs)} RIL component positions "
            "appear in packet events: if the replay looks like a full run, the "
            "RIL's coordinate frame may not match the recorded world (e.g. "
            "dumped from an MCHPRS plot, recorded on an in-world build) -- "
            "unobserved nodes contribute no evidence: their expected "
            "toggle edges stay as holes and their expression/order cases "
            "cannot be proven; check the Loc coordinates"
        )
    alignment_warning = None
    if ril_locs and observed_positions and not matched_locs:
        def _bbox(locs):
            xs = [p[0] for p in locs]
            ys = [p[1] for p in locs]
            zs = [p[2] for p in locs]
            return (f"x {min(xs)}..{max(xs)}, y {min(ys)}..{max(ys)}, "
                    f"z {min(zs)}..{max(zs)}")
        alignment_warning = (
            "no packet events fall on any RIL component position: the replay "
            "was likely recorded in a different world/build than the RIL "
            f"describes (RIL bbox {_bbox(ril_locs)}; replay bbox "
            f"{_bbox(observed_positions)}). Record against the server whose "
            "world the RIL was dumped from, or fix the RIL's Loc coordinates."
        )

    comparator_points = build_comparator_points(
        circuit, tl, style, windows=windows, clock_keep=clock_keep,
        glitch_log=glitch_log)
    expression_points = build_expression_points(
        circuit, tl, style, windows=windows, clock_keep=clock_keep,
        glitch_log=glitch_log)

    glitch_log.sort(key=lambda e: (e["node"], e["tick"], e["stage"]))
    glitch_suppression = {
        "settle_guard": (
            {
                "enabled": True,
                "mode": "auto" if k_override is None else k_override,
                "rule": ("a transition at tick t is suspect when any driver had "
                         "a proven transition at t_d with 0 < t - t_d <= K "
                         "(K = max driver hop-depth, the path-skew bound); it "
                         "is suppressed only when it is a transient excursion: "
                         "the next sample reverts to the previous value within "
                         "K+1 ticks. Persistent and sequential changes are "
                         "kept; suppression errs toward under-counting."),
                "per_node": {
                    n: {"K": w["K"], "drivers": w["drivers"]}
                    for n, w in (windows or {}).items() if w["K"] > 0
                },
            }
            if sg_enabled else {"enabled": False, "mode": "off"}
        ),
        "clock_sync": {
            "enabled": clock_ticks is not None,
            "active": clock_active,
            "clock_events": len(clock_ticks or []),
            "epoch_rule": ("a set_time packet at tick b keeps transitions at "
                           "ticks b and b+1 (b+1 guards delayed elements); "
                           "transitions elsewhere are suppressed"),
        },
        "suppressed": glitch_log,
    }

    total_nodes = len(comp_cov)
    # coverage waivers: documented exclusions leave the obligation and the
    # summary denominators (see mycelium/waivers.py)
    waiver_audit = None
    if waivers:
        from .waivers import apply_waivers
        waiver_audit = apply_waivers(comp_cov, expression_points,
                                     order_points, comparator_points,
                                     waivers)

    covered_expr = sum(1 for e in expression_points
                       if e["covered"] and not e.get("waived"))
    # waived items leave every denominator (and are reported separately)
    toggle_waived = sum(len(c.get("waived_edges") or [])
                        for c in comp_cov.values())
    expr_waived_points = sum(1 for p in expression_points if p.get("waived"))
    expr_waived_cases = sum(len(p.get("waived_cases") or [])
                            for p in expression_points)
    order_waived_points = sum(1 for p in order_points if p.get("waived"))
    order_waived_classes = sum(
        sum(1 for c in (p.get("classes") or []) if c.get("waived"))
        for p in order_points)
    cmp_waived_points = sum(1 for p in comparator_points if p.get("waived"))
    edges_hit_total = sum(len(c["edges_hit"]) for c in comp_cov.values())
    edges_expected_total = sum(len(c["edges_expected"])
                               for c in comp_cov.values())
    expr_cases_hit = sum(len(p["cases_hit"]) for p in expression_points)
    expr_cases_total = sum(len(p["cases_expected"])
                           for p in expression_points)
    order_classes_exercised = sum(
        sum(1 for c in (p.get("classes") or [])
            if c.get("covered") and not c.get("waived"))
        for p in order_points)
    order_classes_total = sum(
        sum(1 for c in (p.get("classes") or []) if not c.get("waived"))
        for p in order_points)
    order_points_undetermined = sum(
        1 for p in order_points
        if p.get("verdict") == "undetermined" and not p.get("waived"))
    return {
        "meta": {
            "tool": "mycelium-mvp",
            "circuit": circuit.name,
            "backend": circuit.backend,
            "total_ticks": total_ticks,
            "nodes": total_nodes,
            **({"waivers": waiver_audit} if waiver_audit else {}),
        },
        "decode_stats": {
            "packet_ok": tl.decode_ok,
            "packet_failures": tl.decode_fail,
            "non_block_skipped": tl.decode_skipped,
            "unknown_block_states": tl.unknown_states,
            "block_entity_data_events": tl.be_data_events,
        },
        "summary": {
            "unobserved_nodes": [
                n for n, c in comp_cov.items() if c["status"] != "observed"
            ],
            # the denominator covers EVERY node with a testable observable:
            # unobserved nodes contribute their expected edges as unhit
            # holes, so the ratio answers "how much of this have I tested?"
            # waived items (documented exclusions) leave the denominator;
            # the *_waived summary keys report them separately
            "toggle_coverage": (
                f"{edges_hit_total}/{edges_expected_total - toggle_waived}"
            ),
            "toggle_edges_total": edges_expected_total,
            "toggle_waived": toggle_waived,
            "expression_points_covered": (
                f"{covered_expr}/{len(expression_points) - expr_waived_points}"
            ),
            "expression_cases_hit": (
                f"{expr_cases_hit}/{expr_cases_total - expr_waived_cases}"
            ),
            "expression_waived_points": expr_waived_points,
            "expression_waived_cases": expr_waived_cases,
            "update_order_points": (
                f"{sum(1 for p in order_points if p['covered'])}"
                f"/{len(order_points) - order_waived_points}"
            ),
            "order_classes_exercised": (
                f"{order_classes_exercised}/{order_classes_total}"
            ),
            "order_points_undetermined": order_points_undetermined,
            "order_waived_points": order_waived_points,
            "order_waived_classes": order_waived_classes,
            "comparator_points_covered": (
                f"{sum(1 for p in comparator_points if p['covered'])}"
                f"/{len(comparator_points) - cmp_waived_points}"
            ),
            "comparator_waived_points": cmp_waived_points,
            "glitches_suppressed": len(glitch_log),
            "position_alignment_warning": alignment_warning,
            "partial_alignment_note": partial_alignment_note,
            "block_type_mismatches": (
                sum(1 for c in comp_cov.values() if c.get("block_mismatches"))
            ),
        },
        "components": comp_cov,
        "expression_cover_points": expression_points,
        "update_order_points": order_points,
        "comparator_cover_points": comparator_points,
        "glitch_suppression": glitch_suppression,
    }
