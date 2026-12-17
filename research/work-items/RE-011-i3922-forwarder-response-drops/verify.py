#!/usr/bin/env python3
"""Verify fifteen evm-rpc write-forwarder drop-glue FDEs in node 115 against a clean-room
rustc 1.95.0 ThinLTO rebuild (Refs 3922). MIT.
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
BIN = "h174d300"
ANCHOR = "drop_174d300"
ANCHORS = ("drop_174d300", "drop_174eff0", "drop_174d2a0", "drop_174d8d0", "drop_174f7f0")
TOOLCHAIN = "rustc 1.95.0, release opt-level 3, lto=thin, codegen-units 256, tikv-jemallocator 0.6.0, hyper 0.14.16 (client http1 http2 stream), http 0.2.12, h2 0.3.27, bytes 1.11.1, futures 0.3.31; module md2 holds the Request/Parts/Uri drop users"
RESP = "drop_in_place$LT$http..response..Response$LT$hyper..body..body..Body$GT$$GT$"
BODY = "drop_in_place$LT$hyper..body..body..Body$GT$"
EXTRA = "drop_in_place$LT$core..option..Option$LT$alloc..boxed..Box$LT$hyper..body..body..Extra$GT$$GT$$GT$"
ONESHOT = "drop_in_place$LT$futures_channel..oneshot..Receiver$LT$http..header..map..HeaderMap$GT$$GT$"
MPSC = "drop_in_place$LT$futures_channel..mpsc..Receiver$LT$core..result..Result$LT$bytes..bytes..Bytes$C$hyper..error..Error$GT$$GT$$GT$"
EXT = "drop_in_place$LT$http..extensions..Extensions$GT$"
HMAP = "drop_in_place$LT$http..header..map..HeaderMap$GT$"
RECV = "drop_in_place$LT$h2..share..RecvStream$GT$"
PARTS = "drop_in_place$LT$http..request..Parts$GT$"
TOBYTES = "3md38drop_fut17h"
TIMEOUT = "3md46drop_t17h"
TBOX = "3md56drop_v17h"
WINDOW_ANCHOR = dict([(PARTS, "drop_174eff0"), ("drop_174eff0", "drop_174eff0"), (TOBYTES, "drop_174d2a0"), (TIMEOUT, "drop_174d8d0"), (TBOX, "drop_174f7f0")])
FORWARDER = "evm-rpc write-forwarder poll body FDE 0x17480e0..0x174bd5e"
BODYDROP = "0x174e090..0x174e346 drop_in_place::<hyper::Body>"
WINDOWS = [
    (0x174D300, 0x174D3C9, "drop_174d300", "drop_in_place::<Result<http::Response<hyper::Body>, hyper::Error>>", [0x174B581], FORWARDER),
    (0x174F040, 0x174F0C0, RESP, "drop_in_place::<http::Response<hyper::Body>>", [0x174A97F, 0x174B106, 0x174BB7F, 0x174D37D], FORWARDER + "; tail jmp from 0x174d300"),
    (0x174E090, 0x174E346, BODY, "drop_in_place::<hyper::Body>", [0x174F07A, 0x1749AB9], "tail jmp from 0x174f040; forwarder 0x1749ab9"),
    (0x174FE20, 0x174FF07, EXTRA, "drop_in_place::<Option<Box<hyper::body::body::Extra>>>", [0x174E260, 0x174E333], BODYDROP),
    (0x174F360, 0x174F41B, ONESHOT, "drop_in_place::<futures_channel::oneshot::Receiver<http::HeaderMap>>", [0x174E319], BODYDROP),
    (0x174D520, 0x174D57A, MPSC, "drop_in_place::<futures_channel::mpsc::Receiver<Result<Bytes, hyper::Error>>>", [0x174E2C3], BODYDROP),
    (0x174E620, 0x174E66B, EXT, "drop_in_place::<http::Extensions>", [0x174F09B, 0x174DEB1], "landing pad of 0x174f040; 0x174de10"),
    (0x174E5D0, 0x174E61B, EXT, "drop_in_place::<http::Extensions> (second identical copy)", [0x174EC70], "0x174ec20, called from 0x174d4f7/0x174d506"),
    (0x174E670, 0x174E7AE, HMAP, "drop_in_place::<http::HeaderMap>", [0x174F048, 0x174DE47, 0x174DEA5], "0x174f040 and 0x174de10"),
    (0x174DEF0, 0x174DF5C, RECV, "drop_in_place::<h2::share::RecvStream>", [0x174E0EC, 0x174E291], BODYDROP),
    (0x174EFF0, 0x174F032, "drop_174eff0", "drop_in_place::<http::Request<hyper::Body>>", [0x174B609], FORWARDER),
    (0x174DE10, 0x174DEC4, PARTS, "drop_in_place::<http::request::Parts>", [0x174EFF7, 0x1749616, 0x174B962], FORWARDER + "; called by 0x174eff0"),
    (0x174D2A0, 0x174D2FE, TOBYTES, "drop_in_place of the hyper::body::to_bytes::<&mut hyper::Body> future (rebuilt as md3::drop_fut)", [0x174B620, 0x174B72D], FORWARDER),
    (0x174D8D0, 0x174D9B2, TIMEOUT, "drop_in_place::<tokio::time::Timeout<to_bytes::<&mut hyper::Body> future>> (rebuilt as md4::drop_t)", [0x174A7A8, 0x174AE22, 0x174B859, 0x174DC7B], FORWARDER + "; also called by 0x174dc60"),
    (0x174F7F0, 0x174F8D9, TBOX, "drop_in_place::<tokio::time::Timeout<Pin<Box<dyn Future + Send>>>> (rebuilt as md5::drop_v)", [0x1749E7B, 0x174B706, 0x174DBB8, 0x174F9BE], FORWARDER + "; also called by 0x174dba0 and by the unregistered poll body 0x174f8e0"),
]
CHAIN = [
    (0x174D4F7, 0x174EC20, "0x174d4f7 jumps to 0x174ec20 (caller of 0x174e5d0)"),
    (0x174D506, 0x174EC20, "0x174d506 calls 0x174ec20"),
]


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
    return json.loads((PACKET / "records.json").read_text(encoding="utf-8"))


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
    print("caller chain: %d/%d direct call/jmp anchors from the forwarder cluster" % (len(CHAIN), len(CHAIN)))
    print("PASS (SELF-TEST): %d/%d windows relocation-qualified, %d B, raw_equal %d, relocation bytes %d; per-window flipped-byte and unmasked negative controls rejected"
          % (len(WINDOWS), len(WINDOWS), total, raw, relb))


def build(harness):
    from census import object_functions
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "-q", "--release", "--bin", BIN,
                        "--", "-C", "save-temps"], cwd=harness, env=env, check=True)
        found = {}
        keys = set(w[2] for w in WINDOWS)
        for o in sorted(glob.glob(tmp + "/release/deps/%s-*.rcgu.o" % BIN)):
            fns = list(object_functions(Path(o).read_bytes()))
            anchors = frozenset(syms[0] for syms, code, rels in fns if syms and syms[0] in ANCHORS)
            for syms, code, rels in fns:
                if not syms:
                    continue
                for key in keys:
                    if syms[0] == key or (key.startswith("drop_in_place$") and key + "17h" in syms[0]) or (key in (TOBYTES, TIMEOUT, TBOX) and key in syms[0]):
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
