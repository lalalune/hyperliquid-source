"""Compare the constructor and both ordered queue walks. Static data only."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
TOOLS = HERE.parents[2] / "tools"
MODEL = HERE.parent / "RE-008-i3926-link-fanout"
UNWIND = HERE.parent / "RE-002-i11364-unwind-sweep-link-fanout"
sys.path.insert(0, str(TOOLS))
import unwind_compare_115 as uc
import x86_115 as x


def load(path):
    spec = importlib.util.spec_from_file_location("broadcast_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prefix = load(HERE / "prefix.py")
routes = load(MODEL / "routes.py")
# The existing unwind verifier imports its local measure.py by bare name.
saved_path = sys.path[:]
previous = sys.modules.get("measure")
try:
    sys.modules["measure"] = load(MODEL / "measure.py")
    prior = load(UNWIND / "verify.py")
finally:
    sys.path[:] = saved_path
    if previous is None:
        del sys.modules["measure"]
    else:
        sys.modules["measure"] = previous
need = prefix.need


def place(body):
    result = bytearray(body)
    for offset, (_, _, address) in prior.CALLS.items():
        need(body[offset:offset+4] == bytes(4), "relocation field")
        struct.pack_into("<i", result, offset, address - prefix.START - offset - 4)
    return bytes(result)


def replay(image, placed):
    routes.check_slots(image)
    need(image.exact_fde(prefix.START) == (prefix.START, prefix.START + len(placed)), "extent")
    # Overlay the complete placed Rust body in the Python decoder only.
    patches = {prefix.START+i: b for i, b in enumerate(placed)}
    results = []
    for line in (MODEL / "cases.tsv").read_text().splitlines():
        form, digits, traced, dest, expected = line.split("\t")
        if dest != "*":
            continue
        codes = [] if digits == "-" else list(map(int, digits))
        keys = [1, 4] if traced == "true" else []
        want = [] if expected == "-" else list(map(int, expected.split(",")))
        native = routes.run(image, form, codes, keys)
        rust = routes.run(image, form, codes, keys, patches=patches)
        need(rust == native and rust[0] == want, "delivery or comparison count")
        results.append([form, digits, bool(keys), rust[0], rust[1]])
    need(len(results) == 26, "case count")
    return results


def check(target, raw, frame):
    parsed, fixed = prior.check(target, raw, frame)
    placed = place(raw)
    node = target.body(prefix.START, 1050)
    need(fixed == [i for i, (l, r) in enumerate(zip(placed, node, strict=True)) if l != r], "placement")
    paths, kills = prefix.compare(placed, node)
    fields = [dict(offset=k, kind=kind, addend=-4) for k, (kind, _, _) in prior.CALLS.items()]
    return dict(fields=fields, unwind=prior.registry.frame_digest(parsed), fixed_differences=fixed,
                decisions=paths, overwritten=[list(item) for item in kills],
                comparisons=replay(x.Image(target.data), placed))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    raw = (UNWIND / "constructor.bin").read_bytes()
    frame = json.loads((UNWIND / "frame.json").read_text())
    if args.rebuild:
        folder = prior.measure.build(constructor=True)
        objects = folder.glob("app-*.net.*.rcgu.o")
        rebuilt, meta = prior.extract(uc.Object(f.read_bytes()) for f in objects)
        need(rebuilt == raw and prior.registry.compiled_frame(meta) == prior.registry.compiled_frame(frame),
             "constructor rebuild")
    result = check(uc.load_target(), raw, frame)
    need(result == json.loads((HERE / "records.json").read_text()), "record drift")
    print("Fanout: 5 symbolic setup paths, 26 paired replays, 188 fixed differences")


if __name__ == "__main__":
    main()
