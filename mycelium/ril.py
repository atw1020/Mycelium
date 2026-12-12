"""RIL (Redstone Intermediate Language) parser for MCHPRS redpiler output.

Implements the grammar from MCHPRS docs/RIL.md: `circuit @name {}` and
`backend_circuit(<backend>) @name {}` headers (block and single-line form),
component lines with `[%name:<ss>, ...]` input lists (signal strengths
validated 0-15), `schematic @name <path>` directives, `test_args` defaults,
and `test(@<src>[, <args>]) <circuit>` blocks whose results are circuits.
`# Loc: (x, y, z)` comments are not part of the spec, but the stock MCHPRS
lexer discards them and we need them for position matching, so they are
extracted into Component.locs.
"""
import hashlib
import re
from dataclasses import dataclass, field

_LOC_RE = re.compile(r"\(\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(-?\d+)\s*\)")
# `circuit @name {` and `backend_circuit(<backend>) @name {`; the trailing
# `(\}?)` also accepts the single-line empty form `... {}`
_CIRCUIT_RE = re.compile(
    r"^(?:backend_circuit\(([^)]*)\)|circuit)\s*@([\w]+)\s*\{\s*(\}?)\s*$")
# `test(@<src>) <header>` / `test(@<src>, <redpiler_args>) <header>`
_TEST_PREFIX_RE = re.compile(
    r"^test\(\s*(@[^,)]+)(?:\s*,\s*(.*?))?\s*\)\s*(.*)$")
_SCHEMATIC_RE = re.compile(r"^schematic\s+@([\w]+)\s+(.+?)\s*$")
_TEST_ARGS_RE = re.compile(r"^test_args\s+(.+?)\s*$")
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
    # set when the circuit is a test(...) result rather than a main circuit
    is_test: bool = False
    test_src: str = None        # the @<src> value, '@' and '%' stripped
    test_args: str = None       # per-test redpiler_args; None means use the
                                # document's test_args default


@dataclass
class Schematic:
    """`schematic @<name> <path>` -- path is relative to the RIL file."""
    name: str
    path: str


@dataclass
class RilDocument:
    """Everything a RIL file declares (spec: MCHPRS docs/RIL.md)."""
    circuits: list = field(default_factory=list)  # main + test, file order
    schematics: list = field(default_factory=list)
    test_args: str = None   # default redpiler_args for test(...) blocks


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


def _parse_input_list(arg, where=""):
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
        if ss.strip():
            try:
                d = int(ss)
            except ValueError:
                raise ValueError(
                    f"{where}: invalid signal strength {ss.strip()!r} "
                    "(expected an integer 0-15)")
            if not 0 <= d <= 15:
                raise ValueError(
                    f"{where}: signal strength {d} out of range 0-15")
        else:
            d = 0
        out.append((val.strip().lstrip("%"), d))
    return out


def parse_ril_document(text):
    """Parse a full RIL file per the MCHPRS spec: circuit headers (plain and
    backend_circuit forms, block and single-line `{}`), schematic directives,
    test_args defaults, and test(...) blocks whose results are circuits.

    Test circuits carry is_test/test_src/test_args and appear in document
    order alongside the main circuits; use parse_ril for the main-circuit
    view. Malformed structure (nested circuits, test blocks inside circuits,
    unterminated blocks, out-of-range signal strengths) raises ValueError
    with the offending line."""
    doc = RilDocument()
    cur = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        code, comment = _strip_comment(raw)
        s = code.strip()
        if not s:
            continue
        if cur is None:
            m = _SCHEMATIC_RE.match(s)
            if m:
                path = m.group(2).strip().strip('"').strip("'")
                doc.schematics.append(Schematic(name=m.group(1), path=path))
                continue
            m = _TEST_ARGS_RE.match(s)
            if m:
                doc.test_args = m.group(1)
                continue
        header, test_src, test_args = s, None, None
        tm = _TEST_PREFIX_RE.match(s)
        if tm:
            if cur is not None:
                raise ValueError(
                    f"line {lineno}: test(...) blocks are top-level, not "
                    "inside a circuit")
            test_src = tm.group(1).lstrip("@").lstrip("%")
            test_args = tm.group(2)
            header = tm.group(3)
        cm = _CIRCUIT_RE.match(header)
        if cm:
            if cur is not None:
                raise ValueError(
                    f"line {lineno}: circuit blocks cannot nest")
            cur = Circuit(name=cm.group(2), backend=cm.group(1),
                          is_test=test_src is not None,
                          test_src=test_src, test_args=test_args)
            if cm.group(3):
                # single-line `circuit @name {}`: complete immediately
                doc.circuits.append(cur)
                cur = None
            continue
        if cur is None:
            continue  # unknown top-level line: skip (spec evolution)
        if s == "}":
            doc.circuits.append(cur)
            cur = None
            continue
        comp_m = _COMPONENT_RE.match(s)
        if not comp_m:
            continue  # unknown in-circuit line: skip, it cannot corrupt state
        comp = Component(name=comp_m.group(1), ctype=comp_m.group(2))
        args = _split_args(comp_m.group(3))
        if args and args[0] == comp.ctype:
            args = args[1:]
        seen_side = False
        for a in args:
            if a.startswith("["):
                where = f"line {lineno}, %{comp.name}"
                parsed = _parse_input_list(a, where)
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
    if cur is not None:
        raise ValueError(
            f"unterminated circuit block @{cur.name}: missing closing '}}'")
    return doc


def parse_ril(text):
    """Parse the main (non-test) circuits of a RIL file. Use
    parse_ril_document for schematics, test_args, and test(...) results."""
    return [c for c in parse_ril_document(text).circuits if not c.is_test]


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
