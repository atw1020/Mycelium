# Mycelium (MVP)

<img src="mycelium_logo.png" alt="Mycelium logo" width="240">

Coverage reports for redstone circuits: MCHPRS RIL circuit + Flashback replay
server packet stream -> JSON coverage report.

## Usage

```bash
# 1. generate the block-state/packet table once (needs an MCHPRS checkout)
python -m mycelium gen-blockdata --mchprs /path/to/MCHPRS

# 2. inspect a replay (debug)
python -m mycelium dump-replay /path/to/replay_dir

# 3. generate a report (settle guard on by default; see "Glitch suppression")
python -m mycelium report --ril circuit.ril --replay /path/to/replay_dir --out report.json

# 3b. glitch-suppression knobs: force a uniform stabilization window, disable
#     the settle guard, or sample only at world-clock epoch boundaries
python -m mycelium report ... --settle-guard 2      # uniform K=2 on every node
python -m mycelium report ... --settle-guard off    # count every edge (glitches included)
python -m mycelium report ... --clock-sync          # only set_time-aligned samples count

# 3c. print a per-component coverage summary from a report -- works on
#     report, merged, and live-mode reports alike: node, location, a /tp
#     command to teleport to it, a STATUS column, a HIT column (hit toggle
#     edges, hit expression vectors, order classes, comparator outcomes,
#     waived items), and the exact missing items (edges, vectors, classes).
#     --missing prints only the components that still owe coverage
python -m mycelium summary report.json
python -m mycelium summary report.json --missing

# 4. live mode: listen on the client<->server TCP connection instead of a
#    replay. Needs sudo; start BEFORE the client connects. The hit log gets
#    two line kinds: UPDATE (every redstone-component block change, the
#    moment its packet arrives) and HIT (coverpoints that get proven).
#    Coverage is evaluated per packet, not per flush -- the 10s interval
#    only delays the report-file write. The report file merges into any
#    report already at --out, so coverage accumulates across sessions.
#    Offline-mode (unencrypted) servers only -- MCHPRS qualifies.
sudo python -m mycelium live --ril circuit.ril \
    --server 127.0.0.1 --port 25565 --out live_report.json --hitlog hits.log
#    --seconds N stops after N seconds; --iface overrides the capture
#    interface (default lo0 for localhost, en0 otherwise)
#
#    Live-capture OS support (the capture layer is the only OS-sensitive
#    part of Mycelium; 'report'/'merge' are pure Python and run anywhere):
#      macOS   lo0/en0, tcpdump ships with the system, needs sudo
#      Linux   concrete interfaces (lo, eth0, wlan0) -- NOT 'any', whose
#              cooked-capture linktype is rejected with a loud warning;
#              needs the tcpdump package + root
#      Windows not supported yet (no tcpdump; Npcap/dumpcap pending) --
#              run server+capture under WSL2, or send Flashback replay
#              zips and use 'report' mode
#    IPv4 only: a server reachable exclusively over IPv6 is not captured.
#
#    On any unfamiliar machine, run the self-test and paste its output
#    when live capture misbehaves -- it checks privileges, tcpdump, the
#    interface, and the whole tcpdump -> pcap -> IPv4/TCP parse chain
#    with a real probe connection to the server port:
sudo python -m mycelium doctor --server 127.0.0.1 --port 25565

# 5. merging is automatic: a report already at the output path is merged
#    into, not overwritten (same for live mode's --out). --into names the
#    merge target explicitly:
python -m mycelium report --ril circuit.ril --replay /path/to/replay2 --out report.json
python -m mycelium report --ril circuit.ril --replay /path/to/replay2 --into report.json

# 6. ... or merge two existing report JSONs
python -m mycelium merge reportA.json reportB.json --out merged.json
```

Replay input: a Flashback replay directory (`meta.json` + `cN.flashback` chunks)
or a single `.flashback` chunk file.

Run the tests (no dependencies, stdlib only):

```bash
python tests/test_ril.py
python tests/test_protocol.py
python tests/test_e2e.py   # needs the blockdata table (step 1)
python tests/test_merge.py
python tests/test_glitch.py  # settle guard + clock sync
python tests/test_gaps.py    # missing-coverage table
python tests/test_capture.py # live capture: pcap/TCP/MC framing
python tests/test_live.py    # live collector: report refresh + hit log
```

Live capture (`live`) parses the Minecraft login/configuration/play state
machines and the post-SetCompression zlib framing directly off the wire
(packet IDs verified against MCHPRS `mc_data/packets.json`), so it needs no
mods on the server. The hit log is append-only and resume-safe: restarting
against an existing log never repeats a hit.

Any packet decode failure aborts `report` before writing (a failure means the
blockdata table or framing does not match the replay); `--allow-decode-failures`
overrides. `--blockdata` defaults to the 1.21.8 table.

## MC versions

Reports are per-protocol: the block-state/packet table in `mycelium/data/`
must match the server's MC version.

| MCHPRS source    | MC     | protocol | table                   |
|------------------|--------|----------|-------------------------|
| v0.5.3 release   | 1.20.4 | 766      | `blocks_1_20_4.json`    |
| master / preview | 1.21.8 | 772      | `blocks_1_21_8.json`    |

Generate a table from any MCHPRS checkout (version auto-detected from
`crates/world/src/lib.rs`):

```bash
python -m mycelium gen-blockdata --mchprs /path/to/MCHPRS
# -> mycelium/data/blocks_1_21_8.json
```

1.21.x changed the `section_blocks_update` header to a single packed
section-position long (verified against MCHPRS source); the decoder picks the
right layout automatically from the table's `protocol` field, or force it with
`--section-layout v1218`. Reports from different MC versions must not be
merged (state ids differ).

## Coverage kinds (MVP)

- **toggle**: per-node **rising/falling edges**. The observable is the
  component's projected value sequence over the run (a torch's `lit` flag *is*
  its output — lit = emitting power; wires carry raw strength; everything else
  is binary on/off). A cover point is an edge `(from, to)` between consecutive
  distinct values; hit edges come only from transitions proven by packet
  events. The expected set is every adjacent pair of the value ladder in
  **both** directions — a component seen at only one value expects both
  directions *from* it (it must be shown leaving and returning). A
  strength-ladder traversal only satisfies the rungs it actually crosses (a
  direct 0→15 jump does not cover the intermediate 0↔7 rungs). The fancier
  "all strengths the drivers can generate" definition is deferred. Nodes
  whose `# Loc:` positions never appear in packets are reported as
  `unobserved` (candidate disconnected wires) -- and **untested is not
  exempt**: their full expected edge set stays in the toggle denominator as
  holes, so the ratio answers "how much of this circuit have I tested?"
  rather than "of whatever emitted packets, how much moved?". Binary
  components are expected to be shown leaving and returning from their state
  (2 edges); wires expect the adjacent strength rungs around their RIL
  declared power.
- **expression** (ORE): input-case coverage for multi-input merge nodes. For
  N inputs the canonical cases are all-zero plus each single-input-high — for
  a 3-input primitive OR gate: `(0,0,0), (1,0,0), (0,1,0), (0,0,1)`. Vectors
  are evaluated at tick boundaries from observed driver **outputs** (a torch's
  `lit` flag — not lever states; inverter torches map lever on → input low).
  Comparators are excluded: their expression coverage is the dedicated
  condition groups below.
- **comparator** (ORE): four condition groups per comparator, A = base (front)
  inputs, B = side inputs: `a_eq_b` (A =,!= B), `a_gt_b` (A >,<= B),
  `a_zero` (A =,!= 0), `b_zero` (B =,!= 0). Each is covered when **both**
  outcomes were observed. Comparisons need real signal strengths: wire dust
  contributes its power, other components contribute 15 when on, and
  comparator-fed drivers are *undecidable* (output strength is not in the block
  state) and excluded from evaluation.
- **update order**: per-node cover points for **order-sensitive** nodes —
  merge nodes with >=2 distinct drivers, where a same-tick change of two
  drivers can make the node's state depend on update order. Coverage is
  defined against the **superset model** (see `mycelium/spec.py`): every
  redstone-faithful backend processes a tick's pending changes in SOME
  order, and two orderings are equivalent when they produce identical
  observable (net-per-tick) state — the equivalence **class** is the
  coverage unit. In an acyclic driver region the end-of-tick state is the
  unique fixed point of the combinational logic, so every ordering at the
  point is equivalent: the point **collapses** to one class (`verdict:
  "collapsed"`), exercised by any same-tick event with >=2 changed drivers.
  Points touching a cycle (feedback — clocked circuits, torch rings) get
  `verdict: "undetermined"`: feedback makes orderings observable, and
  class enumeration for them is pending. A circuit with no multi-driver
  merges reports `0/0`; an unexercised merge reports e.g. `0/1` nodes with
  a `/tp` to go try it (the window is ~50ms — driver path-length skew or
  MCHPRS clocking can produce it).
  Two axes stay OUT of the merge-order classes on purpose: the
  scheduler-policy axis (pending ticks vs update cascades — a backend
  property, addressed by per-backend waivers) and backend quirks (waivers).
  Vanilla batches same-section updates per tick into one
  `ClientboundSectionBlocksUpdatePacket`, so intra-tick transients are
  never visible in packets — coverage here is about what the net-per-tick
  stream can and cannot distinguish, per the spec model.

## Glitch suppression

A **glitch** here means the classic unsynchronized-gate case: an output that
briefly does not match its settled value because its drivers arrived on
different ticks (path-length skew), then bounces back. Glitches must not
count as coverage. Two independent mechanisms, both recorded in the report's
`glitch_suppression` section (suppressed samples are logged there, never
deleted silently):

- **settle guard** (default ON, `--settle-guard auto|off|K`): the RIL gives
  the topology, so each node gets a stabilization window `K` = max hop-depth
  of its drivers (depth = hops from primary inputs; cycle-safe, capped). A
  transition at node *c* at tick *t* is *suspect* when any driver had a
  proven transition at `t_d` with `0 < t - t_d <= K` — the driver vector may
  still be propagating. A suspect transition is suppressed **only** when it
  is a transient excursion: the next sample reverts to the previous value
  within `K+1` ticks. Persistent changes, sequential driver changes, and
  same-tick cascades (Δ=0, vanilla's normal propagation) always survive —
  the guard errs toward *under*-counting, never toward eating real coverage.
  A uniform `K` can be forced with an integer; `off` disables it. Cycles
  (torch loops) get capped depths, i.e. wider windows — conservative.
- **clock sync** (opt-in, `--clock-sync`): only transitions at world-clock
  epoch boundaries count. A recorded `set_time` packet at tick *b* keeps
  transitions at ticks *b* and *b+1* (the guard tick covers delayed
  elements); everything else is suppressed as unaligned. Useful for clocked
  circuits whose stimulus changes on clock edges. Caveats: (1) it needs
  recognizable `set_time` frames (leading packet-id varint + exactly one or
  two more varints); body-only recordings hide them and the filter reports
  itself inactive rather than guessing; (2) a vanilla every-tick time
  broadcast makes every tick a boundary, so the filter degenerates to
  pass-through — the settle guard is the workhorse for vanilla replays.

Both filters apply to toggle edges, expression vectors, and comparator
combos (a glitch vector/combo earns no case coverage). The clock filter and
the settle guard compose: a sample must survive both. Order points are
untouched (they flag simultaneity, not value evidence).

## Report JSON shape

```jsonc
{
  "meta": {"circuit": "...", "total_ticks": 8, "nodes": 10, "replay": {...}},
  "decode_stats": {"packet_ok": 0, "packet_failures": 0, "unknown_block_states": 0},
  "summary": {
    "unobserved_nodes": ["0", "1", "2", "3"],
    // denominator covers EVERY node with a testable observable: unobserved
    // nodes contribute their expected edges as unhit holes
    "toggle_coverage": "4/20",
    "toggle_edges_total": 20,
    "expression_points_covered": "0/1",   // merge nodes fully covered
    "expression_cases_hit": "2/3",        // canonical input-case vectors
    "update_order_points": "0/1",   // covered / order-sensitive nodes
    "order_classes_exercised": "0/1",  // exercised / total non-waived classes
    "comparator_points_covered": "4/4",
    "glitches_suppressed": 1,
    // set when only SOME RIL positions appear in packets: possible RIL/world
    // coordinate-frame mismatch (partial overlap), which silently drops the
    // unmatched nodes. Empty on a clean full run.
    "partial_alignment_note": null
  },
  "glitch_suppression": {
    "settle_guard": {"enabled": true, "mode": "auto",
                     "per_node": {"4": {"K": 1, "drivers": ["5", "7"]}}},
    "clock_sync": {"enabled": false, "active": false, "clock_events": 0},
    "suppressed": [{"node": "4", "tick": 6, "stage": "toggle",
                    "reasons": ["settle-excursion"], "value": "True",
                    "K": 1, "drivers": ["5", "7"]}]
  },
  "components": {
    "9": {"type": "wire", "observed_values": ["False", "True"],
          "observed_strengths": [0, 15], "holes": []},   // strengths = info only
    "4": {"type": "torch", "locs": [[116,8,111]], "status": "observed",
          "missing_coverage": false, "tp_command": "/tp 116.5 8.5 111.5",
          "observed_values": ["False", "True"], "value_ticks": {...},
          // provenance: which tick(s) proved each hit edge
          "edges_hit": [[false, true], [true, false]],
          "edges_hit_detail": [{"edge": [false, true], "ticks": [6]},
                               {"edge": [true, false], "ticks": [12]}],
          "holes": []},
    // wall torches at "torch" positions are ALIAS-EQUIVALENT builds: they
    // count normally and are not flagged. block_mismatches only appears for
    // genuine divergences (e.g. a lamp where the RIL says torch).
    "0": {"type": "repeater", "status": "unobserved", "missing_coverage": true,
          "tp_command": "/tp 114.5 8.5 107.5", "holes": ["False", "True"], ...}
  },
  "expression_cover_points": [{"id": "expr:4", "inputs": ["5", "7"],
                               "cases_expected": [[0,0],[0,1],[1,0]],
                               "cases_hit": [[0,0],[0,1]],
                               "cases_missing": [[1,0]],
                               "covered": false,
                               "tp_command": "/tp 116.5 8.5 111.5"}],
  "update_order_points": [{"id": "order:4", "node": "4", "drivers": ["5", "7"],
                           // drivers whose positions never appear in packets:
                           // a simultaneity involving them is undetectable,
                           // which explains a 0/N order summary
                           "drivers_unobserved": [],
                           // verdict: "collapsed" (acyclic: all orderings
                           // equivalent -> one class) or "undetermined"
                           // (cycle-touched: classes pending enumeration)
                           "verdict": "collapsed",
                           // equivalence classes over sub-tick orderings:
                           // orderings are the full permutations (or "all"
                           // when k! > 24); exercised_ticks are the ticks
                           // where >=2 drivers changed together
                           "classes": [{"id": "C0", "ordering_count": 2,
                                        "orderings": [["5", "7"], ["7", "5"]],
                                        "exercised_ticks": [],
                                        "covered": false}],
                           "covered": false, "events": [],
                           "simultaneous_driver_ticks": [],
                           "tp_command": "/tp 116.5 8.5 111.5", ...}],
  // an exercised event: {"tick": 6, "simultaneous_drivers": ["5", "7"],
  //                      "target_changed_same_tick": true},
  "comparator_cover_points": [{"id": "cmp:7:a_eq_b", "condition": "a_eq_b",
                               "mode": "compare", "observed": ["eq", "neq"],
                               "covered": true, "tp_command": "/tp @s ..."}]
}
```

## Merging reports

Coverage is monotonic -- observed states only accumulate -- so reports for the
same circuit can be merged by unioning their evidence. This is automatic: `report`
and `live` merge into whatever report already exists at their output path instead
of overwriting it, so coverage accumulates across sessions:

```bash
# rerunning into an existing report.json merges into it (no flag needed):
python -m mycelium report --ril circuit.ril --replay replay2 --out report.json

# --into names the merge target explicitly (e.g. to write the result
# somewhere else with --out):
python -m mycelium report --ril circuit.ril --replay replay2 --into report.json

# or merge two report files:
python -m mycelium merge reportA.json reportB.json --out merged.json
```

Merge semantics:

- Every report carries a `meta.ril_sha` fingerprint of its RIL (MCHPRS names
  every dump `redpiler_dump`, so the circuit name alone cannot tell two
  designs apart). Within one revision, components are matched by id.
- **Across RIL revisions, coverage carries over structurally, never by id**
  (node ids are per-dump: the same torch can be `%1` in one revision and
  `%3` in the next). Every component is stamped with a `structure_sig`
  hash of its type, positions, and drivers resolved to positions. A merge
  across revisions only accumulates evidence between components whose
  signatures match **exactly** -- identical coordinates are NOT enough:
  a rewired component at the same position is a different component, and
  the old design's evidence must not accumulate onto it. Matched old
  components are re-keyed into the new design's id space (`meta.cross_design.id_remap`);
  old components with no structural match are retired (listed in
  `meta.retired_components`, zero contribution); cover points follow the
  remap and are dropped when any driver they reference no longer exists.
  The merged report's `ril_sha` becomes `cross:<sha_a>+<sha_b>`, so later
  folds keep taking the verified structural path. Cross-revision merges of
  reports without signatures (legacy/hand-written) are rejected.
- **Merging is alignment-gated per component**: a source only updates a
  component when its packet stream verified that component at its RIL
  position (`status: observed`, no block-type divergence). When builds drift
  across regressions -- a component moved, was removed, or a different block
  sits at its position -- that source is recorded in the component's
  `stale_from` (with a reason) and changes nothing: it can neither add
  evidence nor erase previously merged coverage. `updated_from` lists the
  sources that did contribute. The same gate applies to
  expression/comparator/order points via their node.
- Toggle / expression-case / comparator evidence is unioned (from trusted
  sources); derived fields (`holes`, `edge_holes`, `cases_missing`,
  `covered`, `summary`) are recomputed. Merged components carry
  `edges_expected` / `edges_hit` / `edge_holes`, and the merged summary
  reports `toggle_coverage` over the whole circuit.
- Tick numbers are per-replay, so tick-keyed provenance is namespaced by a
  source label (default: the replay's name, else the file stem):
  `value_ticks` keys become `replayA:3`, and merged update-order points keep
  one entry per node with each event tagged by its `source`. A node is covered
  if EITHER replay exercised a simultaneity. A merged report records its
  history in `meta.sources`, and merging an already-merged report is safe
  (existing event sources are preserved).

## Waivers

Not every coverage hole is a stimulus gap to close: some items are
intentionally not exercised (order semantics verified in simulation,
electrically degenerate input vectors, ...). A **waiver** is a documented,
justified exclusion — the functional-safety pattern: waived items leave
the obligation, are reported separately, and the ratio answers "how much
of what remains to be tested have I tested?" instead of silently
forgiving a hole. **A waiver without a `reason` is rejected at load time**
— an unjustified exclusion is not a waiver.

```bash
python -m mycelium report --ril circuit.ril --replay replay --waivers waivers.json --out report.json
```

```json
{"waivers": [
  {"reason": "order semantics deferred to MCHPRS simulation verification",
   "target": {"node": "1"},
   "what": "order",          // toggle | expression | order | comparator | all
   "items": "all",           // or an explicit list of edges / case vectors /
                             // order class ids / conditions
   "id": "order-sim",        // optional label
   "author": "idw", "date": "2026-12-10"}
]}
```

Semantics:

- **Targeting is structural**, mirroring cross-design merges: name the
  component by `node` — optionally with `structure_sig`, so a rewired or
  moved component REFUSES the waiver instead of silently misapplying it —
  and/or by exact `locs` (id-independent; survives re-dumps that renumber
  nodes). Unresolvable targets are reported under `meta.waivers.unmatched`.
- Waived items leave `holes` / `cases_missing` (components/points gain
  `waived_edges` / `waived_cases` / `waived_classes` /
  `waived_conditions`), summary
  denominators shrink by the waived counts (reported as `*_waived` summary
  keys and `(N waived)` console annotations), and a point whose ENTIRE
  obligation is waived is marked `waived: true` — excluded from both sides
  of its ratio, never counted as covered. `missing_coverage` and `tp`
  waypoints follow the reduced obligation.
- Items that match nothing (a typo'd edge, a vector outside the case
  space) produce a warning and are NOT silently waived; a waiver that
  waived nothing is not recorded as applied.
- **Merges preserve waivers**: waived lists union across sources, covered
  flags recompute from the union, and the audit record
  (`meta.waivers`: applied/unmatched/warnings, with reasons) carries
  forward. Cross-design merges carry order waivers through unchanged
  (class ids are design-independent; the ordering space itself is remapped
  through the structural `id_remap`, and a point is dropped when an
  ordering references a retired driver) — a waiver about the old wiring
  does not follow the component into a new design.
- Waivers apply at `report` time (per replay, against that replay's RIL);
  already-stamped reports keep their waiver annotations through merges.

## Known assumptions (verify against a real replay)

- `ActionGamePacket` payload packet-id inclusion varies by MC version:
  `--packet-ids auto|yes|no` (auto tries id-first, then body-only).
- `section_blocks_update` entry packing differs across MC versions:
  `--section-layout auto|shift32|shift12|v1218|v1218_fixpos` (auto tries both
  with sanity checks; 1.21.x uses the fixed-8-byte section pos, `v1218_fixpos`).
- Generated `/tp` commands are syntax-aware (`--tp-style auto|vanilla|mchprs`):
  MCHPRS's teleport parses bare coordinates or `~` offsets only (no selectors),
  while vanilla chat needs a target (`/tp @s x y z`). `auto` uses MCHPRS
  syntax for redpiler/MCHPRS circuits (circuit name or `backend_circuit` tag
  contains "redpiler"/"mchprs"), vanilla otherwise.
- If the replay never touches any RIL component position, the report carries a
  `position_alignment_warning` (also printed to the console): the replay was
  likely recorded in a different world/build than the RIL describes.
- Snapshot (initial world state) is skipped, so the pre-recording baseline is
  *inferred*: the first packet at a position is itself a transition (the
  server only sends block updates when state changes), so for binary
  observables (torch `lit`, lever `powered`, lamp `lit`) the pre-recording
  value can only be its complement — inferred, and flagged as
  `baseline_inferred` on the component. A component toggled exactly once
  therefore still scores the one edge it showed. For wire strengths the
  origin is unknowable: no baseline is invented and the first hop stays a
  hole. Decoding the replay snapshot would give exact baselines and supersede
  this inference. Components that never change show as `unobserved`.
- Block-entity NBT (repeater delay/lock) is not decoded yet (positions only).
- Block-state table is 1.20.4 (from MCHPRS `mc_data`). For replays recorded on
  other versions, generate a matching table (packet ids + block state ids).

## Verified-from-source notes

- Container format: Moulberry/Flashback `ReplayWriter`/`ReplayReader`
  (magic `0xD780E884`, action table, snapshot, sized action entries;
  `action/next_tick` = tick boundary, `action/game_packet` = packet frame).
- `block_update` (id 8) wire format: packed 64-bit BlockPos
  (`x&0x3FFFFFF<<38 | z&0x3FFFFFF<<12 | y&0xFFF`) + VarInt block-state id
  (MCHPRS `CBlockUpdate`).
- Block-state network ids + packet ids: MCHPRS `mc_data/blocks.json`,
  `mc_data/packets.json`.
