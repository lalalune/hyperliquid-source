#!/usr/bin/env python3
"""Verify the node #115 system transaction projection (0x232dff0, 2,005 B)."""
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
START, END = 0x232DFF0, 0x232E7C5
SIZE = END - START
TARGET_ID = "node115-fp-i3922-evm-rpc-system-transaction-projection-232dff0"
LABEL = "evm-rpc system transaction projection (0x232dff0)"
TABLES = ((0x5EA758, 5), (0x5EA76C, 5))  # recipient kind, envelope conversion
LOCATIONS = ((0x642DC60, b"evm_rpc/src/evm_store.rs", 627, 32),)  # address, file suffix, line, column
CONSTANTS = {0x4507F0: struct.pack("<QQ", 5, 0), 0x450F20: b"\x22" * 16, 0x5EB259: b"system_txs_by_block"}
CALLEES = {  # roles established by other packets or by the arguments here
    0x29BA3D0: "scoped", 0x22DA790: "hash", 0x16EF450: "from_transaction", 0x2310540: "Vec$LT$alloy_primitives..log..Log",
    0x2828870: "IntoIter", 0x23046C0: "Body", 0x43CCD70: "initialize", 0x23012B0: "TxEip4844Variant", 0x23001A0: "TxEip4844$GT$",
    0x23130F0: "Vec$LT$alloy_rpc_types_eth..transaction..Transaction", 0x230BC40: "Block",
}
CARGO = ITEMS / "RE-011-i3922-evm-rpc-server-macro/Cargo.toml"  # existing lockfile, nothing added
CRATES = ("alloy_consensus", "alloy_primitives", "alloy_rpc_types_eth", "once_cell", "tikv_jemallocator")
FILES = ("base.rs", "main.rs", "model.rs")
CONTROLS = (
    ("nonce instead of calldata", 3, (("model.rs", "tx.input().is_empty()", "tx.nonce() == 0"),)),
    ("receipt moved out of the row", 3, (("model.rs", "System { tx, from, .. })", "System { tx, from, receipt: _receipt })"),)),
    ("conversion written in place", 3, (("model.rs", "rpc(Recovered::new_unchecked(tx, from), info)",
        "Transaction::from_transaction(Recovered::new_unchecked(tx, from).convert(), info)"),)),
    ("one codegen unit", 1, ()),
    ("sixteen codegen units", 16, ()),
)


def dependencies():
    cache = ROOT / "work/regdeps-alloy"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                    str(CARGO), "--target-dir", str(cache), "-j4"], check=True)
    deps = cache / "release/deps"
    libs = {}
    for name in CRATES:
        found = sorted(deps.glob(f"lib{name}-*.rlib"))
        check(len(found) == 1, f"{len(found)} builds of {name}")
        libs[name] = found[0]
    return deps, libs


def rebuild(deps, units=3, edit=()):
    where, libs = deps
    ext = lambda *names: [x for n in names for x in ("--extern", f"{n}={libs[n]}")]  # noqa: E731
    base = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "--edition=2021", "-Awarnings",
            "-L", ".", "-L", f"dependency={where}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        texts = {n: (PACKET / n).read_text() for n in FILES}
        for file, old, new in edit:
            check(texts[file].count(old) == 1, f"control anchor {old!r}")
            texts[file] = texts[file].replace(old, new)
        for n, text in texts.items():
            (tmp / n).write_text(text)
        for cmd in (
            ["--crate-type=rlib", "-Ccodegen-units=4", *ext(*CRATES[:4]), "base.rs"],
            ["--crate-type=rlib", f"-Ccodegen-units={units}", *ext(*CRATES[:4]), "--extern", "base=libbase.rlib", "model.rs"],
            ["--crate-name=app", "-Ccodegen-units=1", "-Clto=thin", "-Csave-temps", *ext("tikv_jemallocator"),
             "--extern", "model=libmodel.rlib", "--extern", "base=libbase.rlib", "main.rs"],
        ):
            subprocess.run([*base, *cmd], cwd=tmp, check=True)
        found = []
        for path in sorted(tmp.glob("app.model.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            for names, sec, pos, size in obj.functions():
                name = names[0]
                if "model..Rows$GT$6system17h" in name:
                    code, _ = obj.body(sec, pos, size)
                    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
                            for o, k, a, s in sorted(b14.references(data, name))]
                    rows = ELFFile(io.BytesIO(data)).get_section_by_name(f".rela.rodata.{name}").iter_relocations()
                    entries = {r["r_offset"]: r["r_addend"] for r in rows}
                    jumps, at = [], 0
                    for _, n in TABLES:
                        jumps += [entries.get(at + 4 * i, 0) - 4 * i for i in range(n)]
                        at += 4 * n
                    if len(entries) != len(jumps):
                        jumps = None  # a control may add a table, validate() rejects this
                    found.append((bytes(code), rels, jumps, obj.frame(sec, pos)))
        check(len(found) == 1, f"{len(found)} projections")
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
    jumps = [t + struct.unpack("<i", b14.va_bytes(raw, secs, t + 4 * i, 4))[0] - START for t, n in TABLES for i in range(n)]
    check(jumps == rec["jump_offsets"] and {t for t, _ in TABLES} <= operands, "jump tables")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rmap = {a: d for a, k, d in struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"] + rela["size"]]) if k == 8}
    for va, suffix, line, col in LOCATIONS:
        size, ln, cl = struct.unpack_from("<QII", b14.va_bytes(raw, secs, va, 24), 8)
        check(b14.va_bytes(raw, secs, rmap[va], size).endswith(suffix) and (ln, cl) == (line, col), f"Location {va:#x}")
        check(va in operands, f"Location operand {va:#x}")
    for va, value in CONSTANTS.items():
        check(va in operands and b14.va_bytes(raw, secs, va, len(value)) == value, f"constant {va:#x}")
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
             lambda d, b: d["records"][0]["relocations"][0].update(target_dest="0xdeadbeef") or b)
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
        deps = dependencies()
        with ThreadPoolExecutor(5) as pool:
            main_build = pool.submit(rebuild, deps) if args.write or args.rebuild else None
            tried = list(pool.map(lambda c: rebuild(deps, c[1], c[2]), CONTROLS)) if args.control else []
        if main_build:
            code, rels, jumps, frame = main_build.result()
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
                       relocation_qualified=cmp["relocation_qualified"], jump_offsets=jumps, call_sites=frame["sites"],
                       unwind=dict(result=unwind.cause(frame, b14.TARGET.frame(START)), compiled=b14.encode_frame(frame)),
                       relocations=rels)
            doc = dict(schema_version=1, packet=PACKET.name, component="evm-rpc", issue=3922, target_sha256=SHA256,
                       compiler="rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units=3, alloy-consensus 2.1.1, once_cell 1.21.4, tikv-jemallocator)",
                       bodies_sha256=digest, totals=dict(windows=1, bytes=SIZE, raw_equal_bytes=cmp["raw_equal_bytes"],
                                                         relocations=len(rels), non_relocation_diffs=rec["non_relocation_diffs"]),
                       records=[rec])
            (PACKET / "bodies.bin").write_bytes(code)
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE {len(code)} B")
        if args.rebuild:
            check(code == (PACKET / "bodies.bin").read_bytes(), "rebuilt body differs from committed")
            print("PASS (REBUILD): rebuilt body matches the committed bytes")
        for (name, _, _), (body, crels, _, _) in zip(CONTROLS, tried):
            diffs = len(compare(body, tgt, crels)["non_relocation_difference_offsets"]) if len(body) == SIZE else None
            check(diffs != 0, f"control {name} also matches")
            print(f"CONTROL {name}: {len(body)} B, non-relocation differences {diffs}: rejected")
    doc = json.loads((PACKET / "records.json").read_text())
    bodies = (PACKET / "bodies.bin").read_bytes()
    cmp = validate(raw, secs, fdes, doc, bodies)
    n = negative_controls(raw, secs, fdes, doc, bodies) if args.self_test else 0
    rec = doc["records"][0]
    print(f"PASS: {START:#x} {SIZE} B, {cmp['raw_equal_bytes']} raw-equal, {rec['relocation_count']} relocations, "
          f"{len(rec['call_sites'])} LSDA rows, unwind equal, 0 other differences" + (f", controls={n}/4 rejected" if n else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
