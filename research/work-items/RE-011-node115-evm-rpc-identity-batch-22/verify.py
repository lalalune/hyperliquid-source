#!/usr/bin/env python3
"""Verify the node #115 JSON-RPC route poll (0x2e3cb60, 8,611 B)."""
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
START, END = 0x2E3CB60, 0x2E3ED03
SIZE = END - START
LOCKED = ITEMS / "RE-002-i3929-http-crypto-vendor-wave1/harness/Cargo.toml"  # axum 0.6.20, http 0.2.12, jsonrpsee 0.26.1
TARGET_ID = "node115-fp-i3922-evm-rpc-json-rpc-route-poll-2e3cb60"
LABEL = "evm-rpc JSON-RPC route poll (0x2e3cb60)"
TABLES = ((0x6163F8, 7), (0x616414, 5), (0x616428, 4))  # one per nested future state byte
LOCATIONS = (  # address, file suffix, line, column
    (0x6452E20, b"evm_rpc/src/method_router.rs", 96, 36),
    (0x6452F98, b"axum/src/handler/mod.rs", 257, 1),
    (0x6452E50, b"evm_rpc/src/method_router.rs", 128, 83),
    (0x6452E38, b"evm_rpc/src/method_router.rs", 82, 97),
    (0x6452D90, b"evm_rpc/src/method_router.rs", 157, 25),
)
CALLEES = {  # out-of-line callees whose roles other packets establish or the arguments here show
    0x29C15B0: "scope", 0x1D78580: "from_str", 0x22CFFA0: "ApiError", 0x22D0150: "ErrorObject", 0x2327100: "Entry",
    0x28259A0: "Entry", 0x2E02990: "Entry", 0x2ACC470: "Builder6header", 0x2A5EC30: "into_response",
}
TEXTS = {0x616787: b"Parse error", 0x616792: b"Invalid request", 0x617E88: b"Content-Type", 0x453040: b"application/json"}
FILES = ("base.rs", "main.rs", "model.rs")
CONTROLS = (  # name, edition, source edits
    ("edition 2021", "2021", ()),
    ("body passed to the builder directly", "2024", (("model.rs", ".body(()).map(|r| r.map(|_| reply))", ".body(reply)"),)),
    ("refused batch only locks the log", "2024", (("model.rs", "None => { log.lock().note(&start, &ip, &reply); }", "None => { log.lock(); }"),)),
    ("21 calls per batch", "2024", (("model.rs", "MAX_CALLS: usize = 20", "MAX_CALLS: usize = 21"),)),
    ("weight 4 for a malformed batch", "2024", (("model.rs", "Err(e) => (5,", "Err(e) => (4,"),)),
    ("one-word error type", "2024", (("base.rs", " Big([u64; 7]) = 1,", ""),)),
)


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def dependencies():
    cache = ROOT / "work/regdeps-jobs/axumrpc"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                    str(LOCKED), "--target-dir", str(cache), "-j4"], check=True)
    deps = cache / "release/deps"

    def lib(name, version=""):
        found = [p for p in deps.glob(f"lib{name}-*.rlib")
                 if version in (deps / (p.stem.removeprefix("lib") + ".d")).read_text()]
        check(len(found) == 1, f"{len(found)} builds of {name}")
        return found[0]
    libs = {n: lib(n) for n in ("axum", "jsonrpsee_core", "jsonrpsee_types", "parking_lot", "serde", "serde_json", "tikv_jemallocator")}
    return deps, {**libs, "http1": lib("http", "http-1.")}


def rebuild(deps, edition="2024", edit=()):
    where, libs = deps
    ext = [x for n in libs if n != "tikv_jemallocator" for x in ("--extern", f"{n}={libs[n]}")]
    base = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
            f"--edition={edition}", "-Awarnings", "-L", ".", "-L", f"dependency={where}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        texts = {n: (PACKET / n).read_text() for n in FILES}
        for file, old, new in edit:
            check(texts[file].count(old) == 1, f"control anchor {old!r}")
            texts[file] = texts[file].replace(old, new)
        for n, text in texts.items():
            (tmp / n).write_text(text)
        for cmd in (
            ["--crate-type=rlib", "-Ccodegen-units=16", *ext, "base.rs"],
            ["--crate-type=rlib", "-Ccodegen-units=6", *ext, "--extern", "base=libbase.rlib", "model.rs"],
            ["--crate-name=app", "-Ccodegen-units=1", "-Clto=thin", "-Csave-temps", *ext, "--extern",
             f"tikv_jemallocator={libs['tikv_jemallocator']}", "--extern", "model=libmodel.rlib", "main.rs"],
        ):
            subprocess.run([*base, *cmd], cwd=tmp, check=True)
        found = []
        for path in sorted(tmp.glob("app.model.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            for names, sec, pos, size in obj.functions():
                name = names[0]
                if "4axum7handler" in name and "5route" in name and "drop_in_place" not in name and size > 4000:
                    code, _ = obj.body(sec, pos, size)
                    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
                            for o, k, a, s in sorted(b14.references(data, name))]
                    rows = ELFFile(io.BytesIO(data)).get_section_by_name(f".rela.rodata.{name}").iter_relocations()
                    entries = {r["r_offset"]: r["r_addend"] for r in rows}
                    jumps, at = [], 0
                    for _, n in TABLES:
                        jumps += [entries.get(at + 4 * i, 0) - 4 * i for i in range(n)]
                        at += 4 * n
                    check(edit or edition != "2024" or len(entries) == len(jumps), "jump table entries")
                    found.append((bytes(code), rels, jumps, obj.frame(sec, pos)))
        check(len(found) == 1, f"{len(found)} route polls")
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
    for va, text in TEXTS.items():
        check(b14.va_bytes(raw, secs, va, len(text)) == text and va in operands, f"text {va:#x}")
    jumps = [t + struct.unpack("<i", b14.va_bytes(raw, secs, t + 4 * i, 4))[0] - START for t, n in TABLES for i in range(n)]
    check(jumps == rec["jump_offsets"] and {t for t, _ in TABLES} <= operands, "jump tables")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rmap = {a: d for a, k, d in struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"] + rela["size"]]) if k == 8}
    for va, suffix, line, col in LOCATIONS:
        size, ln, cl = struct.unpack_from("<QII", b14.va_bytes(raw, secs, va, 24), 8)
        check(b14.va_bytes(raw, secs, rmap[va], size).endswith(suffix) and (ln, cl) == (line, col), f"Location {va:#x}")
        check(va in operands, f"Location operand {va:#x}")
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
        with ThreadPoolExecutor(4) as pool:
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
                       compiler="rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, base codegen-units=16, model codegen-units=6, edition=2024, axum 0.6.20, http 0.2.12, jsonrpsee 0.26.1, tikv-jemallocator)",
                       bodies_sha256=digest, totals=dict(windows=1, bytes=SIZE, raw_equal_bytes=cmp["raw_equal_bytes"],
                                                         relocations=len(rels), non_relocation_diffs=rec["non_relocation_diffs"]),
                       records=[rec])
            (PACKET / "bodies.bin").write_bytes(code)
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE {len(code)} B")
        if args.rebuild:
            check(code == (PACKET / "bodies.bin").read_bytes(), "rebuilt body differs from committed")
            print("PASS (REBUILD): rebuilt body matches the committed bytes")
        for (name, *_), (body, crels, _, _) in zip(CONTROLS, tried):
            diffs = len(compare(body, tgt, crels)["non_relocation_difference_offsets"]) if len(body) == SIZE else None
            check(diffs != 0, f"control {name} also matches")
            print(f"CONTROL {name}: {len(body)} B, non-relocation differences {diffs}: rejected")
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
    bodies = (PACKET / "bodies.bin").read_bytes()
    cmp = validate(raw, secs, fdes, doc, bodies)
    n = negative_controls(raw, secs, fdes, doc, bodies) if args.self_test else 0
    rec = doc["records"][0]
    print(f"PASS: {START:#x} {SIZE} B, {cmp['raw_equal_bytes']} raw-equal, {rec['relocation_count']} relocations, "
          f"{len(rec['call_sites'])} LSDA rows, unwind equal, 0 other differences" + (f", controls={n}/4 rejected" if n else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
