#!/usr/bin/env python3
"""Compare all ordinary and returned-error paths in the two exact unlinked objects."""
import argparse
from collections import Counter
from pathlib import Path
import sys

from place import objects, SHA, NAMES

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-009-i3910-open-pair"))
import verify as v


def collect(path, output):
    obj = objects(path)
    assert v.SHA256 == SHA
    image = v.x.load_image(expected=SHA)
    v.check(image)
    cases = list(v.cases())
    assert len(set(cases)) == len(cases) == 630
    inputs = "".join(v.inputs(c) + "\n" for c in cases)
    print("inputs", len(cases), v.digest(inputs))
    target = v.Runner(image)
    actual = {}
    for k, label in NAMES.items():
        compiled = v.Runner(image, cls=v.Compiled)
        compiled.m.bind(k, obj[k])
        hits = Counter()
        for case in cases:
            if case[0] != k:
                continue
            expected = target.run(case)
            got = compiled.run(case)
            assert expected == got and target.heap_events == compiled.heap_events
            hits["cases"] += 1
            events, _, value, _ = got.split("\t")
            hits["commits"] += "W" in events
            hits["empty"] += value == ""
            hits["no_row"] += events == "CWD"
            actual[case] = got
        print(label, dict(hits), "ordinary-path fields", len(compiled.m.reached),
              "of", len(compiled.m.fields))
    traces = "".join(actual[c] + "\n" for c in cases)
    (output / "traces.tsv").write_text(traces)
    print("matched body and allocation traces", len(actual), v.digest(traces))
    v.controls(image, actual)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("objects", type=Path)
    p.add_argument("out", type=Path)
    args = p.parse_args()
    collect(args.objects, args.out)
