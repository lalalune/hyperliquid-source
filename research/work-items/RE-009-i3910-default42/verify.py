"""Reveal the held-out FDEs only after reproducing the frozen forecast."""
import argparse
import json
from pathlib import Path

import forecast as f
from forecast import HERE, require, sha, dump

PREFIX = f.BASE / "RE-009-i3910-default42"
FREEZE = "40b0f6f89823443b58b94dab6bba84b129b548f21c31ccaeeb596b42d26b9ac8"
NAMES = {5: "revm Bytecode default allocation in the outer Once closure",
         10: "revm default bytecode hash OnceLock cold initializer",
         14: "FnOnce vtable shim for the outer Bytecode closure",
         16: "cleanup of the revm BytecodeInner Arc during initialization"}


def read_source(row):
    src = row["source"]
    start = src.get("offset", 0)
    n = row["end"] - row["start"]
    require(src["encoding"] == "binary" and src.get("length", n) == n, "earlier source format")
    blob = Path(src["path"]).read_bytes()[start:start+n]
    require(len(blob) == n and sha(blob) == src["body_sha256"], "earlier source slice")
    return blob


def historical(row):
    spec = row["relocations"]
    arr = json.loads(Path(spec["path"]).read_bytes())
    for k in spec["pointer"]:
        arr = arr[k]
    return [(item["offset"], item["width"]) for item in arr]


def frame_data(frame):
    return {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in f.u.FIELDS}


def compare(node, result, expected):
    require(len(node) == len(result) and node == result and sha(node) == expected, "raw code")


def reject(check, label):
    try:
        check()
    except ValueError:
        return
    raise ValueError("accepted corruption " + label)


def controls(plan):
    # Disturb the inputs that actually selected each role, one at a time.
    w = f.Witness(f.holdout(0))
    o = f.source()
    code, data, slots, evidence = f.select(w, o)
    cases = []
    for name in ("13unwrap_failed", "18handle_alloc_error", "9panic_fmt",
                 "16panic_in_cleanup", "4Once4call", "_rjem_je_malloc", "_rjem_je_sdallocx"):
        slot = slots[name]
        keep = w.rel[slot]
        w.rel[slot] += 1
        reject(lambda: f.select(w, o), name)
        w.rel[slot] = keep
        cases.append(name)
    for name, table in zip(("outer", "inner"), evidence["tables"][:2]):
        p = int(table[0], 16)
        w.rel[p+24], w.rel[p+32] = w.rel[p+32], w.rel[p+24]
        reject(lambda: f.select(w, o), name)
        w.rel[p+24], w.rel[p+32] = w.rel[p+32], w.rel[p+24]
        cases.append("swap " + name)
    for name, k in (("false static conversion", data[28]+8), ("wrong static clone", data[28]),
                    ("wrong Once Location", data[33]), ("wrong setter Location", data[37]),
                    ("wrong diagnostic Location", data[42])):
        old = w.rel[k]
        w.rel[k] += 1
        reject(lambda: f.select(w, o), name)
        w.rel[k] = old
        cases.append(name)
    for addr in code.values():
        reject(lambda: w.body(addr), "removed FDE")
    # Remove witnesses from each group, including one of five repeated calls.
    observe = w.observe
    for root in (f.LEGACY, f.DELEGATION, *f.CLONES, *f.LOGS, f.CLEANUP):
        def altered(a):
            calls, leas = observe(a)
            if a == root:
                if a in f.CLONES:
                    calls.remove(next(r for r in calls if r[1] == code[10]))
                else:
                    calls = [r for r in calls if r[1] != code[16]]
                    leas = [r for r in leas if r[1] not in (data[28], data[41])]
            return calls, leas
        w.observe = altered
        reject(lambda: f.select(w, o), hex(root))
        cases.append("missing witness " + hex(root))
    w.observe = observe
    require(f.select(w, o)[0] == code and f.place(o, code, data, slots) == plan["records"],
            "restore after controls")
    return dict(removed_reads=len(code), rejected=cases)


def reveal(plan, previous):
    e = f.u.load_target()
    o = f.source()
    witnesses = json.loads((HERE / "witnesses.json").read_bytes())
    for item in witnesses:
        a = item["start"]
        n = item["end"] - a
        require(a not in f.OMIT and e.fdes[a]["end"] == a+n, "exterior window")
        compare(e.body(a, n), read_source(item), item["target_body_sha256"])
    require(len(previous) == 4 and len(witnesses) == 9, "source counts")
    rows = []
    blob = bytearray()
    flips = bits = 0
    for prediction, old in zip(plan["records"], previous, strict=True):
        a, z = prediction["start"], prediction["section"]
        size = f.OMIT[a]
        require(old["target"] == "node115" and old["start"] == a and
                prediction["end"] == old["end"] == e.fdes[a]["end"] == a+size, "window")
        target = e.body(a, size)
        raw = bytes.fromhex(prediction["prediction"])
        compiler = o.section(z)
        masks = historical(old)
        prior = read_source(old)
        actual_fields = [(k, 4) for k in sorted(o.relocations(z))]
        require(len(set(masks)) == len(masks) and set(masks) <= set(actual_fields) and
                f.u.same_code(prior, sorted(masks), target), "predecessor fields")
        require(f.u.same_code(compiler, actual_fields, target), "outside ET_REL")
        require(prediction["sha256"] == old["target_body_sha256"], "frozen forecast")
        compare(target, raw, old["target_body_sha256"])
        obj_frame, node_frame = o.frame(z, 0), e.frame(a)
        require(not f.u.differences(obj_frame, node_frame), "call frame or exception record")
        for idx in range(size):
            damaged = raw[:idx] + bytes([raw[idx] ^ 1]) + raw[idx+1:]
            reject(lambda: compare(target, damaged, sha(damaged)), "rebound code")
            flips += 1
        for pos, length in actual_fields:
            for i in range(length * 8):
                other = bytearray(raw)
                other[pos+i//8] ^= 1 << (i % 8)
                reject(lambda: compare(target, other, sha(other)), "changed displacement")
                bits += 1
        rows.append(dict(id=old["id"], start=a, end=a+size, source_offset=len(blob), source_length=size,
                         source_body_sha256=sha(raw), target_body_sha256=sha(target),
                         source_section=z, compiler=sha(compiler), frame=frame_data(obj_frame),
                         compiler_matches=sum(l == r for l, r in zip(compiler, target)),
                         prior_matches=sum(l == r for l, r in zip(prior, target)),
                         prior_masks=len(masks), fields=len(actual_fields), raw_equal_bytes=size,
                         relocations=[]))
        blob += raw
    require(len(blob) == flips == 813 and bits == 960, "negative control count")
    return dict(target_sha256=f.TARGET, prediction_sha256=FREEZE, records=rows,
                controls=dict(code_flips=flips, field_bit_flips=bits, **controls(plan))), bytes(blob)


def propose(report, previous):
    rows = []
    for row, w in zip(report["records"], previous, strict=True):
        src = dict(encoding="binary", path=str(PREFIX / "placed.bin"), offset=row["source_offset"],
                   length=row["source_length"], body_sha256=row["source_body_sha256"])
        entry = dict(w, source=src, prior_candidate=w, label=NAMES[row["source_section"]],
                     evidence=str(PREFIX / "comparison.json"),
                     source_kind="Rust 1.95.0 revm-bytecode 41.0.0 two-CGU object with PC-relative relocations placed",
                     boundary_basis="Complete compiler function, section and matching #115 FDE. "
                                    "Two exterior constructors, two transaction clones, five log helpers, "
                                    "a diagnostic path, loader slots and matched closures determine the operands.")
        del entry["relocations"]
        rows.append(entry)
    names = ("placed.bin", "comparison.json", "previous.json", "witnesses.json", "forecast.json")
    return dict(windows=rows, data_windows=[],
                evidence_sha256={str(PREFIX / name): sha((HERE / name).read_bytes()) for name in names})


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--propose", type=Path)
    args = ap.parse_args()
    plan = f.forecast(0)
    require(sha(dump(plan)) == FREEZE and dump(plan) == dump(f.forecast(0xCC)) ==
            (HERE / "forecast.json").read_bytes(), "frozen solve")
    previous = json.loads((HERE / "previous.json").read_bytes())
    report, blob = reveal(plan, previous)
    for name, content in (("comparison.json", dump(report)), ("placed.bin", blob)):
        if args.save:
            (HERE / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed " + name)
    print(f"node115 {f.TARGET}")
    print("two fills", FREEZE)
    for row in report["records"]:
        print(hex(row["start"]), "ET_REL, prior, new, fields, prior masks",
              *(row[k] for k in ("compiler_matches", "prior_matches", "raw_equal_bytes", "fields", "prior_masks")))
    print("verified", len(blob), "bytes, 4 frames, 813 code flips, 960 field bits,",
          len(report["controls"]["rejected"]), "witness changes and 4 forbidden reads")
    if args.propose:
        with args.propose.open("xb") as out:
            out.write(dump(propose(report, previous)))


if __name__ == "__main__":
    main()
