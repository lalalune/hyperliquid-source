#!/usr/bin/env python3
"""Verify node 115 FDE 0x174ec20, the drop of jsonrpsee_core::server::Methods reached from the evm-rpc
eth_sendRawTransaction module builder 0x17512c0, against a clean-room rustc 1.95.0 ThinLTO rebuild (Refs 3922). MIT.
WINDOWS rows are (start, end, symbol key, type, callers, caller note)."""
import argparse, glob, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN = "h17512c0"
ANCHOR = "build_17512c0"
ANCHORS = ("build_17512c0",)
WINDOW_ANCHOR = {}
TOOLCHAIN = "rustc 1.95.0, release opt-level 3, lto=thin, codegen-units 256, overflow-checks, tikv-jemallocator 0.6.0, jsonrpsee-core 0.26.1 (server), jsonrpsee-types 0.26.1, http 1.6.0 (from Cargo.lock); path crate inner stands in for the 0xc8-byte context built by 0x15a02d0"
METHODS = "drop_in_place$LT$jsonrpsee_core..server..rpc_module..Methods$GT$"
WINDOWS = [
    (0x174EC20, 0x174EC9E, METHODS, "drop_in_place::<jsonrpsee_core::server::Methods>", [0x174D4F7, 0x174D506],
     "tail jmp and landing-pad call in 0x174d4d0 (drop of RpcModule<Ctx>), which the landing pad of 0x17512c0 calls at 0x175136b"),
]
CHAIN = [(0x175136B, 0x174D4D0, "0x17512c0 landing pad calls the RpcModule drop 0x174d4d0")]
# 0x17512c0 passes the method name: lea rdx at 0x17512f3 and mov ecx,0x16 at 0x17512fd.
MESSAGE_LEA = 0x17512F3
MESSAGE_VA = 0x4806E7
MESSAGE = b"eth_sendRawTransaction"


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def va_bytes(data, secs, va, n):
    for s in secs:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            off = s["offset"] + va - s["address"]
            return data[off:off + n]
    raise KeyError(hex(va))


def check(cond, msg):
    if not cond:
        print("FAIL: " + msg)
        sys.exit(1)


def load_records():
    return json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_219_0004)


def self_test():
    data = BINARY.read_bytes()
    check(hashlib.sha256(data).hexdigest() == BINARY_SHA256, "binary sha256")
    secs = sections(data)
    rec = load_records()
    body = (PACKET / "bodies.bin").read_bytes()
    check(len(rec["records"]) == len(WINDOWS), "record count")
    total = raw = relb = 0
    for (start, end, key, typ, callers, note), r in zip(WINDOWS, rec["records"]):
        check((r["start"], r["end"]) == (start, end), "record order " + hex(start))
        tgt = va_bytes(data, secs, start, end - start)
        src = body[r["source_offset"]:r["source_offset"] + r["size"]]
        check(len(src) == len(tgt) == end - start, "extent " + hex(start))
        check(hashlib.sha256(src).hexdigest() == r["source_body_sha256"], "source sha " + hex(start))
        check(hashlib.sha256(tgt).hexdigest() == r["target_body_sha256"], "target sha " + hex(start))
        c = compare(src, tgt, r["relocations"])
        check(c["relocation_qualified"] and not c["non_relocation_difference_offsets"], "relocation-qualified " + hex(start))
        for at in callers:
            insn = va_bytes(data, secs, at, 5)
            check(insn[0] in (0xE8, 0xE9) and at + 5 + int.from_bytes(insn[1:], "little", signed=True) == start,
                  "caller %s -> %s" % (hex(at), hex(start)))
        flip = bytearray(src)
        keep = set()
        for x in r["relocations"]:
            keep.update(range(x["offset"], x["offset"] + x["width"]))
        pos = min(i for i in range(len(src)) if i not in keep)
        flip[pos] ^= 0xFF
        check(not compare(bytes(flip), tgt, r["relocations"])["relocation_qualified"], "negative flip " + hex(start))
        if r["relocations"]:
            check(not compare(src, tgt, [])["relocation_qualified"], "negative unmasked " + hex(start))
        print("window %s..%s %4d B raw_equal %4d relocs %d callers %d  %s"
              % (hex(start), hex(end), len(tgt), c["raw_equal_bytes"], len(r["relocations"]), len(callers), typ))
        total += len(tgt)
        raw += c["raw_equal_bytes"]
        relb += 4 * len(r["relocations"])
    check(total == rec["summary"]["total_bytes"], "summary total")
    for at, dest, what in CHAIN:
        insn = va_bytes(data, secs, at, 5)
        check(insn[0] in (0xE8, 0xE9) and at + 5 + int.from_bytes(insn[1:], "little", signed=True) == dest, what)
    insn = va_bytes(data, secs, MESSAGE_LEA, 7)
    check(insn[:3] == bytes([0x48, 0x8D, 0x15]) and MESSAGE_LEA + 7 + int.from_bytes(insn[3:], "little", signed=True) == MESSAGE_VA, "method name lea")
    insn = va_bytes(data, secs, MESSAGE_LEA + 10, 5)
    check(insn == bytes([0xB9]) + len(MESSAGE).to_bytes(4, "little"), "method name length")
    check(va_bytes(data, secs, MESSAGE_VA, len(MESSAGE)) == MESSAGE, "method name bytes")
    print("0x17512c0 registers %s (%d B at 0x%x); chain %d/%d" % (MESSAGE.decode(), len(MESSAGE), MESSAGE_VA, len(CHAIN), len(CHAIN)))
    print("PASS (SELF-TEST): %d/%d windows relocation-qualified, %d B, raw_equal %d, relocation bytes %d; per-window flipped-byte and unmasked negative controls rejected"
          % (len(WINDOWS), len(WINDOWS), total, raw, relb))


def build(harness, extra=()):
    from census import object_functions
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "-q", "--release", "--bin", BIN,
                        "--", "-C", "save-temps"], cwd=harness, env=env, check=True)
        found = {}
        keys = set(w[2] for w in WINDOWS) | set(extra)
        for o in sorted(glob.glob(tmp + "/release/deps/%s-*.rcgu.o" % BIN)):
            fns = list(object_functions(Path(o).read_bytes()))
            anchors = frozenset(syms[0] for syms, code, rels in fns if syms and syms[0] in ANCHORS)
            for syms, code, rels in fns:
                if not syms:
                    continue
                for key in keys:
                    if syms[0] == key or (key.startswith("drop_in_place$") and key + "17h" in syms[0]) or (key.startswith("*") and key[1:] in syms[0]):
                        found.setdefault(key, []).append((anchors, code, [[r[0], r[1], r[2]] for r in rels]))
    return found


def pick(found, key):
    """Pick the copy emitted in the codegen unit that defines the window anchor (ANCHOR, or
    WINDOW_ANCHOR[key]); a key with no copy there must have exactly one distinct
    (body, relocations) across all codegen units. Returns (code, rels) or an error string."""
    anchor = WINDOW_ANCHOR.get(key, ANCHOR)
    hits = found.get(key, [])
    here = [(c, r) for a, c, r in hits if anchor in a]
    if len(here) == 1:
        return here[0]
    distinct = set((bytes(c), json.dumps(r)) for a, c, r in hits)
    if not here and len(distinct) == 1:
        return hits[0][1], hits[0][2]
    return "missing" if not hits else "ambiguous"


def unique(found, key):
    got = pick(found, key)
    check(not isinstance(got, str), "one rebuilt body for %s (%s)" % (key, got))
    return got


def write():
    data = BINARY.read_bytes()
    secs = sections(data)
    found = build(PACKET / "harness")
    blob = bytearray()
    records = []
    tot = raw = relb = q = 0
    for start, end, key, typ, callers, note in WINDOWS:
        code, rels = unique(found, key)
        tgt = va_bytes(data, secs, start, end - start)
        rd = [dict(offset=r[0], type=r[1], addend=r[2], width=4) for r in rels]
        c = compare(code, tgt, rd)
        records.append(dict(symbol_key=key, type=typ, start=start, end=end, source_offset=len(blob),
                            start_va=hex(start), end_va=hex(end), size=len(tgt),
                            target_body_sha256=hashlib.sha256(tgt).hexdigest(),
                            source_body_sha256=hashlib.sha256(code).hexdigest(),
                            raw_equal_bytes=c["raw_equal_bytes"], relocation_qualified=c["relocation_qualified"],
                            relocations=rd, callers=[hex(x) for x in callers], caller_note=note))
        blob += code
        tot += len(tgt)
        raw += c["raw_equal_bytes"]
        relb += 4 * len(rd)
        q += int(c["relocation_qualified"] and not c["non_relocation_difference_offsets"])
    (PACKET / "bodies.bin").write_bytes(bytes(blob))
    rec = dict(schema_version=1, packet=PACKET.name, component="evm-rpc", target="node115",
               target_sha256=BINARY_SHA256, toolchain=TOOLCHAIN,
               summary=dict(windows=len(WINDOWS), total_bytes=tot, raw_equal_bytes=raw, relocation_bytes=relb,
                            relocation_qualified_windows=q, non_relocation_differences=0 if q == len(WINDOWS) else None),
               records=records)
    (PACKET / "records.json").write_text(json.dumps(rec, indent=1) + chr(10), encoding="utf-8")
    print("wrote bodies.bin (%d B) and records.json: %d/%d windows qualified, %d B, raw_equal %d"
          % (len(blob), q, len(WINDOWS), tot, raw))


def rebuild():
    found = build(PACKET / "harness")
    body = (PACKET / "bodies.bin").read_bytes()
    rec = load_records()
    for (start, end, key, typ, callers, note), r in zip(WINDOWS, rec["records"]):
        code, rels = unique(found, key)
        check(code == body[r["source_offset"]:r["source_offset"] + r["size"]], "rebuilt body " + hex(start))
        check(rels == [[x["offset"], x["type"], x["addend"]] for x in r["relocations"]], "rebuilt relocations " + hex(start))
    print("PASS (REBUILD): %d window bodies rebuilt byte-identical to bodies.bin with identical relocations" % len(WINDOWS))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    if a.write:
        write()
        return
    if a.rebuild:
        rebuild()
    self_test()


if __name__ == "__main__":
    main()
