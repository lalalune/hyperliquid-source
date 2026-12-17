"""One-change controls for the chain probe. Usage: variants.py --out DIR

Each control rebuilds a scratch copy of the probe and prints body sizes, census and the closest node distance."""
import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness
import byte_progress  # noqa: E402, on the path set up by harness

FUSED = "impl<'a, K, V> std::iter::FusedIterator for Iter<'a, K, V> {}\n"
COPY = "|(user, m)| { let user = *user; m.iter().map(move |(k, _)| (user, *k)) }"
CONTROLS = {
    "committed probe": None,
    "FusedIterator removed": (FUSED, ""),
    "user captured by reference": (COPY, "|(user, m)| m.iter().map(move |(k, _)| (*user, *k))"),
    "user bound by value in the pattern": (COPY, "|(&user, m)| m.iter().map(move |(k, _)| (user, *k))"),
}
NEAREST = [0x229BCE0, 0x229C670, 0x2369600, 0x236D510]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    out = Path(parser.parse_args().out).resolve()
    node = harness.Node()
    for number, (label, change) in enumerate(CONTROLS.items()):
        packet = out / ("chain%d" % number)
        shutil.rmtree(packet, ignore_errors=True)
        shutil.copytree(HERE / "probe", packet / "probe")
        if change:
            path = packet / "probe/app/src/main.rs"
            text = path.read_text()
            harness.require(change[0] in text, label)
            path.write_text(text.replace(*change))
        objects = harness.build(out, packet / "probe")
        print(label, flush=True)
        for token in ("iter..adapters..chain..Chain", "spec_from_iter_nested..SpecFromIterNested"):
            for fn in sorted(harness.functions(objects, token), key=lambda f: (len(f.body), f.name)):
                kind = "size_hint" if "9size_hint" in fn.name else "next" if "4next" in fn.name else "collect"
                print("  %-9s %4d B census %s" % (kind, len(fn.body), [hex(m["start"]) for m in harness.census(node, fn)]))
                for start in NEAREST:
                    native = node.body(start)
                    if len(native) == len(fn.body):
                        c = byte_progress.compare(fn.body, native, fn.relocations)
                        print("            %s: %d of %d bytes outside relocation fields equal" % (
                            hex(start), c["equal_non_relocation_bytes"], c["non_relocation_bytes"]))


if __name__ == "__main__":
    main()
