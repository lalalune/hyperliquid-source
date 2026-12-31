#!/usr/bin/env python3
"""Verify the node #115 Tokio polls of the blocking eth_estimateGas and eth_call jobs."""
import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts/node/115/hl-node"
ITEMS = ROOT / "research/work-items"
B7 = ITEMS / "RE-011-node115-evm-rpc-identity-batch-7"
TOKIO = ITEMS / "RE-001-node115-foundation-blocking/Cargo.toml"
JEMALLOC = ITEMS / "RE-011-i3922-permit-wait/harness/Cargo.toml"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-002-node115-std-census"), str(B7)]
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from verify import references, source_tables  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

JOBS = (
    dict(id="node115-fp-i3922-evm-rpc-estimate-gas-job-poll-2b29f80", cfg=None, start=0x2B29F80, end=0x2B2A966,
         label="evm-rpc eth_estimateGas blocking job poll (0x2b29f80)", tables=(0x6048B4, 0x6048C4)),
    dict(id="node115-fp-i3922-evm-rpc-call-job-poll-2b215d0", cfg="call", start=0x2B215D0, end=0x2B22006,
         label="evm-rpc eth_call blocking job poll (0x2b215d0)", tables=(0x6045C4, 0x6045D4)),
)
LOCATIONS = (  # address, file suffix, line, column
    (0x644A990, b"evm_rpc/src/evm_rpc.rs", 466, 34),
    (0x6445D60, b"src/runtime/blocking/task.rs", 32, 14),
)
PLAIN, TLS = (2, 4, 9, 41, 42), (22, 23)
BYTES = ("cfa", "cie", "lsda")


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def encode_frame(frame):
    return {f: frame[f].hex() if f in BYTES and frame[f] is not None
            else list(frame[f]) if f == "types" and frame[f] is not None else frame[f] for f in unwind.FIELDS}


def decode_frame(rec):
    return {f: bytes.fromhex(rec[f]) if f in BYTES and rec[f] is not None
            else tuple(rec[f]) if f == "types" and rec[f] is not None else rec[f] for f in unwind.FIELDS}


def va_bytes(raw, secs, va, size):
    for s in secs:
        if s["address"] <= va and va + size <= s["address"] + s["size"]:
            o = s["offset"] + va - s["address"]
            return raw[o:o + size]
    raise ValueError(f"VA {va:#x}+{size} outside ELF sections")


def dependencies():
    """Offline, locked builds of the vendored Tokio 1.53.1 and jemallocator inputs."""
    out = {}
    for key, manifest in (("tokio", TOKIO), ("tikv_jemallocator", JEMALLOC)):
        cache = ROOT / "work/regdeps-jobs" / key
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                        str(manifest), "--target-dir", str(cache), "-j4"], check=True)
        out[key], = (cache / "release/deps").glob(f"lib{key}-*.rlib")
    return out


def rebuild(job, deps, edit=None):
    base = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "--edition=2021", "-Awarnings", "-L", "."]
    for lib in deps.values():
        base += ["-L", f"dependency={lib.parent}"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        for name in ("model.rs", "probe.rs", "main.rs"):
            text = (PACKET / name).read_text()
            for file, old, new in edit or ():
                if file == name:
                    check(text.count(old) == 1, f"control anchor {old!r}")
                    text = text.replace(old, new)
            (tmp / name).write_text(text)
        cfg = ["--cfg", job["cfg"]] if job["cfg"] else []
        for cmd in (
            ["--crate-type=rlib", "-Ccodegen-units=1", "model.rs"],
            ["--crate-type=rlib", "-Ccodegen-units=2", *cfg, "--extern", f"tokio={deps['tokio']}",
             "--extern", "model=libmodel.rlib", "probe.rs"],
            ["--crate-name=app", "-Ccodegen-units=1", "-Clto=thin", "-Csave-temps", "--extern",
             f"tikv_jemallocator={deps['tikv_jemallocator']}", "--extern", "probe=libprobe.rlib", "main.rs"],
        ):
            subprocess.run([*base, *cmd], cwd=tmp, check=True)
        found = []
        for path in sorted(tmp.glob("app.probe.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            for names, sec, pos, size in obj.functions():
                name = names[0]
                if "7runtime4task3raw4poll17h" in name:
                    code, _ = obj.body(sec, pos, size)
                    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
                            for o, k, a, s in sorted(references(data, name))]
                    for r in rels:
                        if r["type"] == 22:
                            r["relaxation"] = "gottpoff-ie-le"
                    found.append((bytes(code), rels, source_tables(data, name)[0], obj.frame(sec, pos)))
        check(len(found) == 1, f"{len(found)} task polls")
        return found[0]


def destination(tgt, start, r):
    value, = struct.unpack_from("<i", tgt, r["offset"])
    if r["type"] == 22:
        return value  # local-exec offset of the symbol
    if r["type"] == 23:
        return value - r["addend"]
    return start + r["offset"] - r["addend"] + value


TARGET = unwind.load_target()


def validate(raw, secs, fdes, doc, bodies):
    check(doc["target_sha256"] == SHA256, "target sha256 mismatch")
    check(hashlib.sha256(bodies).hexdigest() == doc["bodies_sha256"], "bodies.bin sha256 mismatch")
    check(len(doc["records"]) == len(JOBS), "record count")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rmap = {a: d for a, k, d in struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"] + rela["size"]]) if k == 8}
    for va, suffix, line, col in LOCATIONS:
        size, ln, cl = struct.unpack_from("<QII", va_bytes(raw, secs, va, 24), 8)
        check(va_bytes(raw, secs, rmap[va], size).endswith(suffix) and (ln, cl) == (line, col), f"Location {va:#x}")
    out, at = [], 0
    for job, rec in zip(JOBS, doc["records"], strict=True):
        start, end = job["start"], job["end"]
        size = end - start
        check((rec["start"], rec["end"], rec["length"], rec["source_offset"]) == (start, end, size, at), "extent mismatch")
        check(start in fdes and fdes[start]["end"] == end, "FDE mismatch")
        tgt, code = va_bytes(raw, secs, start, size), bodies[at:at + size]
        at += size
        check(len(code) == size, "body size")
        check(hashlib.sha256(tgt).hexdigest() == rec["target_body_sha256"], "target body sha256")
        check(hashlib.sha256(code).hexdigest() == rec["source_body_sha256"], "source body sha256")
        rels = rec["relocations"]
        cmp = compare(code, tgt, rels)
        check(cmp["relocation_qualified"] and not cmp["non_relocation_difference_offsets"], "non-relocation differences")
        there, back = {}, {}
        for r in rels:
            check(r["type"] in PLAIN + TLS, "relocation type")
            dest = destination(tgt, start, r)
            check(dest == int(r["target_dest"], 16), f"destination drift at +{r['offset']:#x}")
            space = "tls" if r["type"] in TLS else "got" if r["type"] in (9, 41, 42) else "va"
            check(there.setdefault((space, r["symbol"]), dest) == dest, f"{r['symbol']} has two destinations")
            check(back.setdefault((space, dest), r["symbol"]) == r["symbol"], f"{dest:#x} has two symbols")
        check(("va", LOCATIONS[1][0]) in back, "Tokio Location operand")
        check(("va", LOCATIONS[0][0]) in back, "job Location operand")
        jumps = [t + struct.unpack("<i", va_bytes(raw, secs, t + 4 * i, 4))[0] - start for t in job["tables"] for i in range(4)]
        check(jumps == rec["jump_offsets"], f"jump tables {jumps}")
        operands = {int(r["target_dest"], 16) + r["addend"] + 4 for r in rels if r["type"] == 2}
        check(set(job["tables"]) <= operands, "jump table operand")
        want, frame = TARGET.frame(start), decode_frame(rec["unwind"]["compiled"])
        check(unwind.cause(frame, want) == rec["unwind"]["result"], "unwind verdict")
        check(rec["unwind"]["result"] in ("equal", "padding"), "unwind record differs")
        check(rec["call_sites"] == json.loads(json.dumps(want["sites"])), "LSDA call sites")
        out.append((cmp, len(rels), len(want["sites"]), rec["unwind"]["result"]))
    check(at == len(bodies), "trailing body bytes")
    return out


def negative_controls(raw, secs, fdes, doc, bodies):
    def flip(d, b):
        b = bytes([b[0] ^ 0xFF]) + b[1:]
        d["bodies_sha256"] = hashlib.sha256(b).hexdigest()
        d["records"][0]["source_body_sha256"] = hashlib.sha256(b[:d["records"][0]["length"]]).hexdigest()
        return b

    def tls(d, b):
        next(r for r in d["records"][1]["relocations"] if r["type"] == 22).pop("relaxation")
        return b
    cases = (flip, lambda d, b: b[:-1], lambda d, b: d["records"][1]["relocations"].pop(0) and b,
             lambda d, b: d["records"][0]["relocations"][0].update(target_dest="0xdeadbeef") or b, tls)
    for i, case in enumerate(cases, 1):
        d = copy.deepcopy(doc)
        b = case(d, bodies)
        try:
            validate(raw, secs, fdes, d, b)
        except ValueError:
            continue
        raise AssertionError(f"control {i} accepted")
    return len(cases)


CONTROLS = (  # name, job, source edits: near misses that must not match
    ("two integer words in place of the name", 0, (
        ("model.rs", "Name(&'static str), Other", "Name((u64, u64)), Other"), ("model.rs", "name: &'static str", "name: (u64, u64)"),
        ("probe.rs", "name: &'static str", "name: (u64, u64)"))),
    ("inputs 16 bytes larger", 0, (("model.rs", "Option<u128>, [u128; 31]", "Option<u128>, [u128; 32]"),)),
    ("result with its own Vec drop", 1, (("model.rs", "std::mem::ManuallyDrop<Vec<u64>>", "Vec<u64>"),)),
)


def main():
    ap = argparse.ArgumentParser()
    for flag in ("--write", "--rebuild", "--control", "--self-test"):
        ap.add_argument(flag, action="store_true")
    args = ap.parse_args()
    raw = BINARY.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA256, "target binary sha256 mismatch")
    secs = [s for s in sections(raw) if s["address"]]
    fdes = {f["start"]: f for f in eh_frame_records(raw, secs)[1]}
    target = {j["start"]: va_bytes(raw, secs, j["start"], j["end"] - j["start"]) for j in JOBS}
    if args.write or args.rebuild or args.control:
        deps = dependencies()
        with ThreadPoolExecutor(4) as pool:
            built = list(pool.map(lambda j: rebuild(j, deps), JOBS)) if args.write or args.rebuild else []
            tried = list(pool.map(lambda c: rebuild(JOBS[c[1]], deps, c[2]), CONTROLS)) if args.control else []
        code = b"".join(b[0] for b in built)
        if args.write:
            records, at = [], 0
            for job, (body, rels, jumps, frame) in zip(JOBS, built, strict=True):
                tgt = target[job["start"]]
                check(len(body) == len(tgt), f"{job['label']}: {len(body)} B")
                for r in rels:
                    r["target_dest"] = hex(destination(tgt, job["start"], r))
                cmp = compare(body, tgt, rels)
                records.append(dict(
                    id=job["id"], label=job["label"], start=job["start"], end=job["end"], length=len(tgt), source_offset=at,
                    target_body_sha256=hashlib.sha256(tgt).hexdigest(), source_body_sha256=hashlib.sha256(body).hexdigest(),
                    raw_equal_bytes=cmp["raw_equal_bytes"], relocation_count=len(rels),
                    non_relocation_diffs=len(cmp["non_relocation_difference_offsets"]),
                    relocation_qualified=cmp["relocation_qualified"], jump_offsets=jumps, call_sites=frame["sites"],
                    unwind=dict(result=unwind.cause(frame, TARGET.frame(job["start"])), compiled=encode_frame(frame)),
                    relocations=rels))
                at += len(tgt)
            doc = dict(schema_version=1, packet=PACKET.name, component="evm-rpc", issue=3922, target_sha256=SHA256,
                       compiler="rustc 1.95.0 (opt-level=3, lto=thin, overflow-checks=yes, codegen-units model 1 / probe 2 / app 1, tokio 1.53.1, tikv-jemallocator)",
                       bodies_sha256=hashlib.sha256(code).hexdigest(),
                       totals=dict(windows=len(records), bytes=at, raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records),
                                   relocations=sum(r["relocation_count"] for r in records),
                                   non_relocation_diffs=sum(r["non_relocation_diffs"] for r in records)),
                       records=records)
            (PACKET / "bodies.bin").write_bytes(code)
            (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
            print(f"WROTE {len(code)} B, {len(records)} records")
        if args.rebuild:
            check(code == (PACKET / "bodies.bin").read_bytes(), "rebuilt bodies differ from committed")
            print("PASS (REBUILD): rebuilt bodies match the committed bytes")
        for (name, i, _), (body, rels, _, frame) in zip(CONTROLS, tried):
            tgt = target[JOBS[i]["start"]]
            diffs = len(compare(body, tgt, rels)["non_relocation_difference_offsets"]) if len(body) == len(tgt) else None
            check(diffs != 0, f"control {name} also matches")
            print(f"CONTROL {name}: {len(body)} B, non-relocation differences {diffs}: rejected")
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    bodies = (PACKET / "bodies.bin").read_bytes()
    for rec, (cmp, rels, sites, verdict) in zip(doc["records"], validate(raw, secs, fdes, doc, bodies)):
        print(f"{rec['start']:#x}: {rec['length']} B, {cmp['raw_equal_bytes']} raw-equal, {rels} relocations, "
              f"{sites} LSDA rows, unwind {verdict}, 0 other differences")
    n = negative_controls(raw, secs, fdes, doc, bodies) if args.self_test else 0
    print(f"PASS: 2/2 windows relocation-qualified, controls={n}/5 rejected" if n else "PASS: 2/2 windows relocation-qualified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
