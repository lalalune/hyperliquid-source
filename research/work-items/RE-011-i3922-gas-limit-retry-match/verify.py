#!/usr/bin/env python3
"""Verify the node #115 gas-limit retry (0x2a05ac0, 1,174 B)."""
import argparse
import copy
import hashlib
import importlib.util
import io
import json
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = next(p for p in PACKET.parents if (p / "AGENTS.md").is_file())
ITEMS = ROOT / "research/work-items"
_spec = importlib.util.spec_from_file_location("batch14", ITEMS / "RE-011-node115-evm-rpc-identity-batch-14/verify.py")
b14 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b14)
from elftools.elf.elffile import ELFFile  # noqa: E402

check, unwind, compare, SHA256 = b14.check, b14.unwind, b14.compare, b14.SHA256
START, END = 0x2A05AC0, 0x2A05F56
SIZE = END - START
TARGET_ID = "node115-i3922-gas-limit-retry-2a05ac0"
LABEL = "evm-rpc gas-limit retry of a simulated call (0x2a05ac0)"
CALLEES = {  # out-of-line callees, by a part of the harness symbol
    0x2962AA0: "simulate", 0x29F0370: "ExecutionResult", 0x29F0D70: "Vec$LT$base..Log", 0x2309A30: "drop_in_place$LT$base..Log",
    0x29E7050: "RawTable", 0x29EC970: "Touched",
}
CALLERS = (0x2A07EBA, 0x2A0807A)  # both in 0x2a07040
REASONS = (0x603028, (17, 19, 18, 20, 21, 17))  # out-of-gas cause to error variant
FILES = ("base.rs", "main.rs", "model.rs")
UNITS = 2
SWAP = "OutOfGasError::Memory => Self::MemoryOutOfGas(gas),\n            OutOfGasError::MemoryLimit => Self::MemoryLimitOutOfGas(gas)"
CONTROLS = (  # name, codegen units of base.rs, source edits
    ("types in one codegen unit", 1, ()),
    ("one unit, reason conversion always inlined", 1, (("base.rs", "    pub fn halt(", "    #[inline(always)] pub fn halt("),)),
    ("result moved out before the match", UNITS, (("model.rs", "match done.result {", "let ResultAndState { result, .. } = done;\n    match result {"),)),
    ("empty revert data kept", UNITS, (("base.rs", "if output.is_empty() { Self { output: None } } else { Self { output: Some(output) } }", "Self { output: Some(output) }"),)),
    ("nonce overflow kept as a halt", UNITS, (("base.rs", "            HaltReason::NonceOverflow => Self::NonceMaxValue,\n", ""),)),
    ("highest limit reported", UNITS, (("model.rs", "let asked = tx.gas_limit;", "let asked = highest;"),)),
    ("memory causes exchanged", UNITS, (("base.rs", SWAP, SWAP.replace("Self::MemoryOutOfGas", "@").replace("Self::MemoryLimitOutOfGas", "Self::MemoryOutOfGas").replace("@", "Self::MemoryLimitOutOfGas")),)),
)


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def dependencies():
    cache = ROOT / "work/regdeps-jobs/tikv_jemallocator"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                    str(b14.JEMALLOC), "--target-dir", str(cache), "-j4"], check=True)
    lib, = (cache / "release/deps").glob("libtikv_jemallocator-*.rlib")
    return lib


def rebuild(lib, units=UNITS, edit=()):
    base = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "--edition=2024", "-Awarnings",
            "-L", ".", "-L", f"dependency={lib.parent}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        texts = {n: (PACKET / n).read_text() for n in FILES}
        for file, old, new in edit:
            check(texts[file].count(old) == 1, f"control anchor {old!r}")
            texts[file] = texts[file].replace(old, new)
        for n, text in texts.items():
            (tmp / n).write_text(text)
        for cmd in (
            ["--crate-type=rlib", f"-Ccodegen-units={units}", "base.rs"],
            ["--crate-type=rlib", "-Ccodegen-units=2", "--extern", "base=libbase.rlib", "model.rs"],
            ["--crate-name=app", "-Ccodegen-units=1", "-Clto=thin", "-Csave-temps", "--extern", f"tikv_jemallocator={lib}",
             "--extern", "model=libmodel.rlib", "main.rs"],
        ):
            subprocess.run([*base, *cmd], cwd=tmp, check=True)
        found = []
        for path in sorted(tmp.glob("app.model.*.rcgu.o")):
            data = path.read_bytes()
            obj, elf = unwind.Object(data), ELFFile(io.BytesIO(data))
            for names, sec, pos, size in obj.functions():
                name = names[0]
                if "5model5retry17h" in name:
                    code, _ = obj.body(sec, pos, size)
                    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
                            for o, k, a, s in sorted(b14.references(data, name))]
                    table = [s.data() for s in elf.iter_sections() if ".Lswitch.table." in s.name and "5retry" in s.name]
                    check(len(table) <= 1, "switch tables")
                    table = list(struct.unpack(f"<{len(table[0]) // 8}Q", table[0])) if table else []
                    found.append((bytes(code), rels, table, obj.frame(sec, pos)))
        check(len(found) == 1, f"{len(found)} retry bodies")
        return found[0]


def validate(raw, secs, fdes, doc, bodies):
    check(doc["target_sha256"] == SHA256, "target sha256 mismatch")
    check(hashlib.sha256(bodies).hexdigest() == doc["bodies_sha256"], "bodies.bin sha256 mismatch")
    rec, = doc["records"]
    check((rec["start"], rec["end"], rec["length"]) == (START, END, SIZE) and fdes[START]["end"] == END, "extent")
    tgt = b14.va_bytes(raw, secs, START, SIZE)
    check(len(bodies) == SIZE, "body size")
    check(hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"], "target body sha256")
    check(hashlib.sha256(bodies).hexdigest() == rec["source_body_sha256"], "source body sha256")
    rels = rec["relocations"]
    cmp = compare(bodies, tgt, rels)
    check(cmp["relocation_qualified"] and not cmp["non_relocation_difference_offsets"], "non-relocation differences")
    there, back, operands = {}, {}, set()
    for r in rels:
        check(r["type"] in b14.PLAIN, "relocation type")
        dest = b14.destination(tgt, START, r)
        check(dest == int(r["target_dest"], 16), f"destination drift at +{r['offset']:#x}")
        space = "got" if r["type"] in (9, 41, 42) else "va"
        check(there.setdefault((space, r["symbol"]), dest) == dest, f"{r['symbol']} has two destinations")
        check(back.setdefault((space, dest), r["symbol"]) == r["symbol"], f"{dest:#x} has two symbols")
        operands.add(dest + r["addend"] + 4)
    for va, part in CALLEES.items():
        check(part in back.get(("va", va), ""), f"callee {va:#x}")
    check(struct.unpack("<6Q", b14.va_bytes(raw, secs, REASONS[0], 48)) == REASONS[1] and REASONS[0] in operands, "out-of-gas table")
    check(rec["switch_table"] == list(REASONS[1]), "compiled out-of-gas table")
    for va in CALLERS:
        call = b14.va_bytes(raw, secs, va, 5)
        check(call[0] == 0xE8 and va + 5 + struct.unpack("<i", call[1:])[0] == START, f"caller {va:#x}")
    want, frame = b14.TARGET.frame(START), b14.decode_frame(rec["unwind"]["compiled"])
    check(rec["unwind"]["result"] == unwind.cause(frame, want) == "equal", "unwind record differs")
    check(rec["call_sites"] == json.loads(json.dumps(want["sites"])), "LSDA call sites")
    return cmp


def negative_controls(raw, secs, fdes, doc, bodies):
    def flip(d, b):
        b = bytes([b[0] ^ 0xFF]) + b[1:]
        d["bodies_sha256"] = d["records"][0]["source_body_sha256"] = hashlib.sha256(b).hexdigest()
        return b
    cases = (flip, lambda d, b: b[:-1], lambda d, b: d["records"][0]["relocations"].pop(0) and b,
             lambda d, b: d["records"][0]["relocations"][0].update(target_dest="0xdeadbeef") or b,
             lambda d, b: d["records"][0]["switch_table"].sort() or b)
    for i, case in enumerate(cases, 1):
        d = copy.deepcopy(doc)
        b = case(d, bodies)
        try:
            validate(raw, secs, fdes, d, b)
        except ValueError:
            continue
        raise AssertionError(f"control {i} accepted")
    return len(cases)


def main():
    ap = argparse.ArgumentParser()
    for flag in ("--write", "--rebuild", "--control", "--self-test"):
        ap.add_argument(flag, action="store_true")
    args = ap.parse_args()
    raw = b14.BINARY.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA256, "target binary sha256 mismatch")
    secs = [s for s in b14.sections(raw) if s["address"]]
    fdes = {f["start"]: f for f in b14.eh_frame_records(raw, secs)[1]}
    tgt = b14.va_bytes(raw, secs, START, SIZE)
    if args.write or args.rebuild or args.control:
        lib = dependencies()
        with ThreadPoolExecutor(3) as pool:
            main_build = pool.submit(rebuild, lib) if args.write or args.rebuild else None
            tried = list(pool.map(lambda c: rebuild(lib, c[1], c[2]), CONTROLS)) if args.control else []
        if main_build:
            code, rels, table, frame = main_build.result()
        if args.write:
            check(len(code) == SIZE, f"{len(code)} B")
            for r in rels:
                r["target_dest"] = hex(b14.destination(tgt, START, r))
            cmp = compare(code, tgt, rels)
            digest = hashlib.sha256(code).hexdigest()
            rec = dict(id=TARGET_ID, label=LABEL, start=START, end=END, length=SIZE, source_offset=0,
                       target_body_sha256=hashlib.sha256(tgt).hexdigest(), source_body_sha256=digest,
                       raw_equal_bytes=cmp["raw_equal_bytes"], relocation_count=len(rels),
                       non_relocation_diffs=len(cmp["non_relocation_difference_offsets"]),
                       relocation_qualified=cmp["relocation_qualified"], switch_table=table, call_sites=frame["sites"],
                       unwind=dict(result=unwind.cause(frame, b14.TARGET.frame(START)), compiled=b14.encode_frame(frame)),
                       relocations=rels)
            doc = dict(schema_version=1, packet=PACKET.name, component="evm-rpc", issue=3922, target_sha256=SHA256,
                       compiler="rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units base 2 / model 2 / app 1, edition=2024, tikv-jemallocator 0.6.0)",
                       bodies_sha256=digest, totals=dict(windows=1, bytes=SIZE, raw_equal_bytes=cmp["raw_equal_bytes"],
                                                         relocations=len(rels), non_relocation_diffs=rec["non_relocation_diffs"]),
                       records=[rec])
            (PACKET / "bodies.bin").write_bytes(code)
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE {len(code)} B")
        if args.rebuild:
            check(code == (PACKET / "bodies.bin").read_bytes() and table == list(REASONS[1]), "rebuilt body differs from committed")
            print("PASS (REBUILD): rebuilt body and out-of-gas table match the committed ones")
        for (name, *_), (body, crels, table, _) in zip(CONTROLS, tried):
            diffs = len(compare(body, tgt, crels)["non_relocation_difference_offsets"]) if len(body) == SIZE else None
            check(diffs != 0 or table != list(REASONS[1]), f"control {name} also matches")
            print(f"CONTROL {name}: {len(body)} B, non-relocation differences {diffs}, table {table}: rejected")
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    bodies = (PACKET / "bodies.bin").read_bytes()
    cmp = validate(raw, secs, fdes, doc, bodies)
    n = negative_controls(raw, secs, fdes, doc, bodies) if args.self_test else 0
    rec = doc["records"][0]
    print(f"PASS: {START:#x} {SIZE} B, {cmp['raw_equal_bytes']} raw-equal, {rec['relocation_count']} relocations, "
          f"{len(rec['call_sites'])} LSDA rows, unwind equal, 0 other differences" + (f", controls={n}/5 rejected" if n else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
