"""One-change controls for the writer probe. Usage: variants.py --out DIR

Each control rebuilds a scratch copy of the probe and prints the write_value body sizes and the census."""
import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

BOUND = """        let inner = match self {
            SmallMap::Small(d) => Iter::Small(d.iter()),
            SmallMap::Large(m) => Iter::Large(m.iter()),
        };
        Rows(inner)
"""
ARMS = """        match self {
            SmallMap::Small(d) => Rows(Iter::Small(d.iter())),
            SmallMap::Large(m) => Rows(Iter::Large(m.iter())),
        }
"""
CONTROLS = {
    "committed probe": None,
    "iterator wrapped in each match arm": ("app/src/main.rs", BOUND, ARMS),
    "second integer user removed": ("app/src/main.rs", "fu::compact(black_box(&(1_u64, 2_u64, vec![3_u64])))", "0"),
    "tuple holds the map reference, not a reference to it": ("app/src/main.rs", "&(h, &a)", "&(h, a)"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    out = Path(parser.parse_args().out).resolve()
    node = harness.Node()
    for number, (label, change) in enumerate(CONTROLS.items()):
        packet = out / ("variant%d" % number)
        shutil.rmtree(packet, ignore_errors=True)
        shutil.copytree(HERE / "probe", packet / "probe")
        if change:
            path = packet / "probe" / change[0]
            text = path.read_text()
            harness.require(change[1] in text, label)
            path.write_text(text.replace(change[1], change[2]))
        rows = sorted((len(f.body), [hex(m["start"]) for m in harness.census(node, f)])
                      for f in harness.functions(harness.build(out, packet / "probe"), "2fu11write_value17h"))
        print(label, rows, flush=True)


if __name__ == "__main__":
    main()
