"""Compare code and exception metadata from the same #115 group and oracle builds."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("group_probe", HERE/"census.py")
groups = importlib.util.module_from_spec(spec)
spec.loader.exec_module(groups)
import unwind_compare_115 as unwind
REF = HERE.parent / "RE-010-node115-reference-admission-pair"
require = groups.require


def compare_copy(image, packet, layout):
    census = json.loads((packet/"census.json").read_bytes())
    require(census["target_sha256"] == unwind.SHA256, "target")
    blob = (packet/"bodies.bin").read_bytes()
    rows = {r["symbol"]: r for r in census["records"] if r["copy"] == layout}
    results = {}

    def inspect(folder):
        for path in sorted(folder.glob("*.rcgu.o")):
            obj = unwind.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in set(names) & rows.keys():
                    row = rows[name]
                    va, pos = row["start"], row["source_offset"]
                    body, fields = obj.body(sec, off, size)
                    require(size == row["bytes"] and body == blob[pos:pos+size] and
                            groups.sha(body) == row["source_body_sha256"], "rebuild")
                    target = image.body(va, size)
                    require(groups.sha(target) == row["target_body_sha256"] and
                            unwind.same_code(body, fields, target), "code")
                    have, want = obj.frame(sec, off), image.frame(va)
                    require(va not in results and have and want, "unique frames")
                    cause = unwind.cause(have, want)
                    require(cause == "equal", "frame " + cause)
                    for key in ("cie", "cfa", "lsda"):
                        if want[key]:
                            bad = dict(want)
                            bad[key] = groups.flip(want[key], 0)
                            require(key in unwind.differences(have, bad), "undetected " + key)
                    results[va] = dict(symbol=name, result=cause, target=want, compiled=have)

    return inspect, rows, results


def main(write):
    spec = importlib.util.spec_from_file_location("reference", REF/"census.py")
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    w1 = ref.load("timed-recording-account-wrappers-wave1")
    w2 = ref.load("timed-recording-wrappers-wave2")
    evm = ref.load("evm-handlers")
    libs, _, _ = w1.ensure_deps(evm)
    image = unwind.load_target()
    results = {}
    for layout, shift in (("timed", 0), ("recording", 0xb70)):
        for packet in (HERE, REF):
            inspect, rows, got = compare_copy(image, packet, layout)
            if packet == REF:
                ref.compile_reference(shift, w1, w2, evm, libs, False, inspect)
            else:
                groups.compile_copy(shift, False, inspect)
            require(len(got) == len(rows) and results.keys().isdisjoint(got), "frame coverage")
            results.update(got)
    require(len(results) == 16, "scope")
    doc = dict(target_sha256=unwind.SHA256, frames={hex(k): results[k] for k in sorted(results)})
    encoded = json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True) + "\n"
    out = HERE/"frames.json"
    if write:
        out.write_text(encoded)
    require(out.read_text() == encoded, "frame export")
    print("RE-010 #3924", unwind.SHA256)
    for va, row in doc["frames"].items():
        target = row["target"]
        print(va, row["result"], "CFA", len(row["compiled"]["cfa"]), len(target["cfa"]),
              "LSDA", len(target["lsda"] or b""), target["personality"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
