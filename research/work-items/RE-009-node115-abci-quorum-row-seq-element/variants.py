"""One-change controls for the qrs element probe. Usage: variants.py --out DIR

Each control rebuilds a scratch copy of the probe and prints the closure sizes, census and the distance to 0x2292c50."""
import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness
import byte_progress  # noqa: E402, on the path set up by harness

TWO = "pub r0: Vec<(u64, Row0)>, pub r1: Vec<(u64, Row1)>"
CONTROLS = {
    "committed probe": [],
    "one row type (field r1 removed)": [(TWO, "pub r0: Vec<(u64, Row0)>"), ("r0: Vec::new(), r1: Vec::new()", "r0: Vec::new()")],
    "rows hold u64 tuples (h: six u64, a: Vec<(u64, u64)>, b: BTreeMap<u64, String>)": [
        ("pub h: [u8; 24], pub a: Vec<u32>, pub b: (String, String)",
         "pub h: (u64, u64, u64, u64, u64, u64), pub a: Vec<(u64, u64)>, pub b: std::collections::BTreeMap<u64, String>")],
}
NEAREST = 0x2292C50


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    out = Path(parser.parse_args().out).resolve()
    node = harness.Node()
    native = node.body(NEAREST)
    for number, (label, changes) in enumerate(CONTROLS.items()):
        packet = out / ("qrs%d" % number)
        shutil.rmtree(packet, ignore_errors=True)
        shutil.copytree(HERE / "probe", packet / "probe")
        path = packet / "probe/app/src/main.rs"
        text = path.read_text()
        for old, new in changes:
            harness.require(old in text, label)
            text = text.replace(old, new)
        path.write_text(text)
        objects = harness.build(out, packet / "probe")
        print(label, flush=True)
        for fn in sorted(harness.functions(objects, "try_for_each4call28", strict=False), key=lambda f: (len(f.body), f.name)):
            line = "  closure %4d B census %s" % (len(fn.body), [hex(m["start"]) for m in harness.census(node, fn)])
            if len(native) == len(fn.body):
                c = byte_progress.compare(fn.body, native, fn.relocations)
                line += "; 0x2292c50: %d of %d bytes outside relocation fields equal" % (
                    c["equal_non_relocation_bytes"], c["non_relocation_bytes"])
            print(line)


if __name__ == "__main__":
    main()
