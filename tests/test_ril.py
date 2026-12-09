import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from mycelium.ril import parse_ril, pick_circuit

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


if __name__ == "__main__":
    for fn in list(globals().values()):
        if callable(fn) and getattr(fn, "__name__", "").startswith("test_"):
            fn()
            print(f"ok {fn.__name__}")
