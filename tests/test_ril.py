import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.ril import (parse_ril, parse_ril_document, pick_circuit,
                          Schematic)

SAMPLE = (Path(__file__).parent / "sample_and_gate.ril").read_text()


def test_parses_components():
    c = pick_circuit(parse_ril(SAMPLE), "last")
    assert len(c.components) == 10
    t = c.components["4"]
    assert t.ctype == "torch"
    assert t.inputs == [("5", 0), ("7", 0)]
    assert t.locs == [(116, 8, 111)]


def test_repeater_args_and_locs():
    c = pick_circuit(parse_ril(SAMPLE))
    r = c.components["0"]
    assert r.scalars == ["4", "false", "false", "false"]
    assert r.inputs == [("1", 0)]
    assert r.locs == [(114, 8, 107)]


def test_wire_inputs():
    c = pick_circuit(parse_ril(SAMPLE))
    w = c.components["9"]
    assert w.scalars == ["0"]
    assert w.inputs == [("4", 1)]


def test_multiple_circuits_last_wins():
    twice = SAMPLE + "\n" + SAMPLE
    cs = parse_ril(twice)
    assert len(cs) == 2
    assert pick_circuit(cs, "last") is cs[1]
    assert pick_circuit(cs, 0) is cs[0]


def test_backend_circuit_header():
    """backend_circuit(<backend>) @name {} is the spec form -- no 'circuit'
    keyword after the parens -- and the backend name must be captured."""
    text = ("backend_circuit(mchprs) @dump {\n"
            "  %0 = lever true  # Loc: (1, 2, 3)\n"
            "}\n")
    cs = parse_ril(text)
    assert len(cs) == 1
    assert cs[0].backend == "mchprs"
    assert cs[0].name == "dump"
    assert cs[0].components["0"].locs == [(1, 2, 3)]


def test_single_line_empty_circuit():
    cs = parse_ril("circuit @empty {}\nbackend_circuit(vanilla) @e2 {}\n")
    assert [c.name for c in cs] == ["empty", "e2"]
    assert cs[1].backend == "vanilla"
    assert all(not c.components for c in cs)


def test_schematic_and_test_blocks():
    text = SAMPLE + """
schematic @build builds/main.schem
test_args --clock
test(@%6) circuit @case1 {
  %0 = lever true  # Loc: (1, 2, 3)
}
test(@%8, extra) backend_circuit(mchprs) @case2 {}
"""
    doc = parse_ril_document(text)
    assert doc.test_args == "--clock"
    assert doc.schematics == [Schematic(name="build", path="builds/main.schem")]
    # parse_ril keeps its contract: main circuits only
    mains = parse_ril(text)
    assert [c.name for c in mains] == ["redpiler_dump"]
    assert len(mains[0].components) == 10  # test components must not leak in
    # test circuits are parsed, marked, and ordered after their source
    tests = [c for c in doc.circuits if c.is_test]
    assert [c.name for c in tests] == ["case1", "case2"]
    assert tests[0].test_src == "6" and tests[0].test_args is None
    assert tests[0].components["0"].locs == [(1, 2, 3)]
    assert tests[1].test_src == "8" and tests[1].test_args == "extra"
    assert tests[1].backend == "mchprs"
    assert not tests[1].components


def test_out_of_range_signal_strength_rejected():
    bad = "circuit @x {\n  %0 = wire 0, [%1:16]  # Loc: (1, 2, 3)\n}\n"
    try:
        parse_ril(bad)
        raise AssertionError("out-of-range distance must be rejected")
    except ValueError as exc:
        assert "0-15" in str(exc) and "line 2" in str(exc), exc


def test_unterminated_circuit_rejected():
    try:
        parse_ril("circuit @x {\n  %0 = lever true\n")
        raise AssertionError("unterminated circuit must be rejected")
    except ValueError as exc:
        assert "unterminated" in str(exc), exc


if __name__ == "__main__":
    for fn in list(globals().values()):
        if callable(fn) and getattr(fn, "__name__", "").startswith("test_"):
            fn()
            print(f"ok {fn.__name__}")
