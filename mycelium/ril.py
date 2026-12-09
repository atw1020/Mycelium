"""RIL (Redstone Intermediate Language) parser for MCHPRS redpiler output.

Parses `circuit @name { ... }` blocks including `# Loc: (x, y, z)` comments,
which the stock MCHPRS lexer discards but we need for position matching.
Grammar: see MCHPRS docs/RIL.md.
"""
import hashlib
import re
from dataclasses import dataclass, field

_LOC_RE = re.compile(r"\(\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(-?\d+)\s*\)")
_CIRCUIT_RE = re.compile(r"^(?:backend_circuit\(([^)]*)\)\s+)?circuit\s+@([\w]+)\s*\{$")
_COMPONENT_RE = re.compile(r"^%([\w]+)\s*=\s*([\w]+)\s*(.*)$")


def ril_fingerprint(text):
    """Stable hash of RIL content, for merge-lineage checks.

    Whitespace-normalized (per-line strip, blank lines dropped) so cosmetic
    re-dumps hash identically; any structural change (component moved, added,
    removed, rewired) changes the hash. MCHPRS names every dump
    "redpiler_dump", so this is the only reliable way to tell two designs
    apart when merging coverage reports."""
    norm = "\n".join(ln.strip() for ln in text.splitlines() if ln.strip())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


@dataclass
class Component:
    name: str
    ctype: str                      # repeater, torch, wire, lever, ...
    scalars: list = field(default_factory=list)   # raw scalar args
    inputs: list = field(default_factory=list)    # [(value_name, ss), ...]
    side_inputs: list = field(default_factory=list)
    locs: list = field(default_factory=list)      # [(x, y, z), ...]


@dataclass
class Circuit:
    name: str
    backend: str = None
    components: dict = field(default_factory=dict)
    order: list = field(default_factory=list)


def _strip_comment(line):
    in_str = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_str = not in_str
        elif ch == "#" and not in_str:
            return line[:i], line[i + 1:]
    return line, ""


def _split_args(s):
    parts, depth, cur, in_str = [], 0, "", False
    for ch in s:
        if ch == '"':
            in_str = not in_str
        if not in_str:
            if ch in "[(":
                depth += 1
            elif ch in "])":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(cur.strip())
                cur = ""
                continue
        cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def _parse_input_list(arg):
    inner = arg.strip()
    if inner.startswith("["):
        inner = inner[1:]
    if inner.endswith("]"):
        inner = inner[:-1]
    out = []
    for part in inner.split(","):
        part = part.strip()
        if not part:
            continue
        val, _, ss = part.partition(":")
        out.append((val.strip().lstrip("%"), int(ss) if ss.strip() else 0))
    return out


def parse_ril(text):
    """Parse all circuits in a RIL file. Non-circuit globals are skipped."""
    circuits = []
    cur = None
    for raw in text.splitlines():
        code, comment = _strip_comment(raw)
        s = code.strip()
        if not s:
            continue
        m = _CIRCUIT_RE.match(s)
        if m and cur is None:
            cur = Circuit(name=m.group(2), backend=m.group(1))
            continue
        if cur is not None:
            if s == "}":
                circuits.append(cur)
                cur = None
                continue
            cm = _COMPONENT_RE.match(s)
            if cm:
                comp = Component(name=cm.group(1), ctype=cm.group(2))
                args = _split_args(cm.group(3))
                if args and args[0] == comp.ctype:
                    args = args[1:]
                seen_side = False
                for a in args:
                    if a.startswith("["):
                        parsed = _parse_input_list(a)
                        if seen_side:
                            comp.side_inputs.extend(parsed)
                        else:
                            comp.inputs.extend(parsed)
                        seen_side = True
                    else:
                        comp.scalars.append(a)
                if comment:
                    comp.locs = [
                        (int(a), int(b), int(c))
                        for a, b, c in _LOC_RE.findall(comment)
                    ]
                cur.components[comp.name] = comp
                cur.order.append(comp.name)
    return circuits


def pick_circuit(circuits, spec="last"):
    """spec: 'last', 'first', integer index, or circuit name."""
    if not circuits:
        raise ValueError("no circuits found in RIL file")
    if spec == "last":
        return circuits[-1]
    if spec == "first":
        return circuits[0]
    try:
        return circuits[int(spec)]
    except ValueError:
        pass
    for c in circuits:
        if c.name == spec:
            return c
    raise ValueError(f"circuit {spec!r} not found")
