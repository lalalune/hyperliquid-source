#!/usr/bin/env python3
"""Verify the node #115 eth_estimateGas handler poll (0x2a225c0, 3,471 B)."""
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
START, END = 0x2A225C0, 0x2A2334F
SIZE = END - START
TARGET_ID = "node115-fp-i3922-evm-rpc-estimate-gas-handler-poll-2a225c0"
LABEL = "evm-rpc eth_estimateGas handler poll (0x2a225c0)"
TABLES = ((0x601440, 4), (0x601450, 5), (0x601464, 4))  # one per nested future state byte
NAME = (0x6023ED, b"eth_estimateGas")
LOCATIONS = (  # address, file suffix, line, column
    (0x64455E8, b"evm_rpc/src/evm_rpc.rs", 430, 26),
    (0x6444ED8, b"evm_rpc/src/evm_rpc.rs", 461, 20),
    (0x6443D70, b"base/src/lu.rs", 111, 16),
    (0x6443D58, b"base/src/lu.rs", 116, 5),
)
CALLEES = {  # out-of-line callees whose roles other packets establish
    0x2A04070: "acquire", 0x2B3A8C0: "spawn", 0x2E4AF00: "JoinHandle", 0x29E9670: "HashMap",
}
FILES = ("base.rs", "lu.rs", "main.rs", "model.rs")
CONTROLS = (
    ("name before closure in the wrapper", 1, (("model.rs", "&self, job: F, name: &'static str", "&self, name: &'static str, job: F"),
        ("model.rs", 'estimate_job(state, (request, overrides), name, permit), "eth_estimateGas")', '@E'),
        ("model.rs", "run_expensive(move |state, name, permit| @E", 'run_expensive("eth_estimateGas", move |state, name, permit| estimate_job(state, (request, overrides), name, permit))'),
        ("model.rs", 'call_job(state, (request, block_id, overrides, block), name, permit), "eth_call")', '@C'),
        ("model.rs", "run_expensive(move |state, name, permit| @C", 'run_expensive("eth_call", move |state, name, permit| call_job(state, (request, block_id, overrides, block), name, permit))'))),
    ("early return on a failed join", 1, (("model.rs", "name).await;\n        out.map_err(Error::from)", "name).await?;\n        Ok(out)"),)),
    ("constant outer exit", 1, (("model.rs", "if let Some(ret) = early::<Result<[u64; 4], Reply>>()", "if let Some(ret) = None::<Result<[u64; 4], Reply>>"),)),
    ("sixteen codegen units", 16, ()),
)


def _strict_object_pairs_215_2204(pairs):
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
    deps = cache / "release/deps"
    return deps, {n: next(deps.glob(f"lib{n}-*.rlib")) for n in ("tokio", "anyhow", "tikv_jemallocator")}


def rebuild(deps, units=1, edit=()):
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
            ["--crate-type=rlib", "-Ccodegen-units=1", *ext("tokio", "anyhow"), "base.rs"],
            ["--crate-type=rlib", f"-Ccodegen-units={units}", *ext("tokio", "anyhow"), "--extern", "base=libbase.rlib", "model.rs"],
            ["--crate-name=app", "-Ccodegen-units=1", "-Clto=thin", "-Csave-temps", *ext("tikv_jemallocator"),
             "--extern", "model=libmodel.rlib", "main.rs"],
        ):
            subprocess.run([*base, *cmd], cwd=tmp, check=True)
        found = []
        for path in sorted(tmp.glob("app.model.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            for names, sec, pos, size in obj.functions():
                name = names[0]
                if "12estimate_gas28_$u7b$$u7b$closure" in name and "drop_in_place" not in name and size > 500:
                    code, _ = obj.body(sec, pos, size)
                    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
                            for o, k, a, s in sorted(b14.references(data, name))]
                    rows = ELFFile(io.BytesIO(data)).get_section_by_name(f".rela.rodata.{name}").iter_relocations()
                    entries = {r["r_offset"]: r["r_addend"] for r in rows}
                    jumps, at = [], 0
                    for _, n in TABLES:
                        jumps += [entries[at + 4 * i] - 4 * i for i in range(n)]
                        at += 4 * n
                    check(len(entries) == len(jumps), "jump table entries")
                    found.append((bytes(code), rels, jumps, obj.frame(sec, pos)))
        check(len(found) == 1, f"{len(found)} handler polls")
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
    check(b14.va_bytes(raw, secs, NAME[0], len(NAME[1])) == NAME[1] and NAME[0] in operands, "job name literal")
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
                       compiler="rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units=1, tokio 1.53.1, anyhow 1.0.86, tikv-jemallocator)",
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
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    bodies = (PACKET / "bodies.bin").read_bytes()
    cmp = validate(raw, secs, fdes, doc, bodies)
    n = negative_controls(raw, secs, fdes, doc, bodies) if args.self_test else 0
    rec = doc["records"][0]
    print(f"PASS: {START:#x} {SIZE} B, {cmp['raw_equal_bytes']} raw-equal, {rec['relocation_count']} relocations, "
          f"{len(rec['call_sites'])} LSDA rows, unwind equal, 0 other differences" + (f", controls={n}/4 rejected" if n else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
