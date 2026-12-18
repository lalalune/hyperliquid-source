"""One-change controls for the filtered iterator probe. Usage: variants.py --out DIR"""
import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness
import byte_progress  # noqa: E402, on the path set up by harness

CONTROLS = {
    "committed probe": None,
    "outer closure borrows t (no move)": (".flat_map(move |(user, m)|", ".flat_map(|(user, m)|"),
    "filter reads word 1 instead of word 2": ("v[2] == *t", "v[1] == *t"),
}
NEAREST = 0x22B4EB0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    out = Path(parser.parse_args().out).resolve()
    node = harness.Node()
    native = node.body(NEAREST)
    for number, (label, change) in enumerate(CONTROLS.items()):
        packet = out / ("filter%d" % number)
        shutil.rmtree(packet, ignore_errors=True)
        shutil.copytree(HERE / "probe", packet / "probe")
        if change:
            path = packet / "probe/app/src/main.rs"
            text = path.read_text()
            harness.require(change[0] in text, label)
            path.write_text(text.replace(*change))
        objects = harness.build(out, packet / "probe")
        print(label, flush=True)
        for fn in sorted(harness.functions(objects, "flatten..FlatMap"), key=lambda f: (len(f.body), f.name)):
            line = "  next %4d B census %s" % (len(fn.body), [hex(m["start"]) for m in harness.census(node, fn)])
            if len(native) == len(fn.body):
                c = byte_progress.compare(fn.body, native, fn.relocations)
                line += "; 0x22b4eb0: %d of %d bytes outside relocation fields equal" % (
                    c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            print(line)


if __name__ == "__main__":
    main()
