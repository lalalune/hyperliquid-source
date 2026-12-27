#!/usr/bin/env python3
"""RE-001 3906: duplicate-key IndexMap sequence visitors at 0x2b5d5d0 and 0x2b5f7b0 (foundation part p05).

verify.py --build --write   cargo build of harness/ (save-temps), write census.json, bodies.bin and the shard
verify.py --build           rebuild and require the committed census
verify.py                   recheck the committed bodies against #115 (masked compare, relocations, controls)
"""
import argparse, hashlib, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-001-i3917-bridge-retain-predicates")]
from objects import Image, functions_in  # noqa: E402
import byte_progress  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/foundation-dupkey-visitors-p05.json"
MARK = "MapVisitor"
TARGETS = {0x2b5d5d0: ("serde_json", 0x1e3a352), 0x2b5f7b0: ("rmp_serde", 0x19f4f59),
           0x2b4fbe0: ("rmp_serde", 0x19744b9), 0x4704120: ("rmp_serde", 0x30b0019)}


def build(out):
    env = {**os.environ, "CARGO_INCREMENTAL": "0", "RUSTFLAGS": "-C save-temps", "CARGO_TARGET_DIR": out}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--workspace"], check=True,
                   cwd=HERE / "harness", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    found, shared = [], {}
    for path in sorted(Path(out, "release/deps").glob("hl_node115_p05_dupkey*-*.rcgu.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for name, body, rows in functions_in(raw, shared):
            if MARK in name and "visit_seq" in name:
                found.append((name, body, rows))
    return found


def relocs(rows):
    out = []
    for r in rows:
        row = dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
        if r["kind"] == 22:
            row["relaxation"] = "gottpoff-ie-le"
        out.append(row)
    return out


def census(found, img):
    windows, pool = [], b""
    for va, (deser, site) in sorted(TARGETS.items()):
        n = img.ends[va] - va
        tb = img.read(va, n)
        hits = []
        for name, body, rows in found:
            if len(body) != n:
                continue
            rel = relocs(rows)
            try:
                res = byte_progress.compare(body, tb, rel)
            except SystemExit:
                continue
            except Exception:
                continue
            if res["relocation_qualified"]:
                hits.append((name, body, rel, res))
        byte_progress.require(bool(hits), "no compiled body matches %x" % va)
        name, body, rel, res = sorted(hits)[0]
        byte_progress.require(b"cate key" in tb, "duplicate key literal")
        byte_progress.require(img.read(site, 1) == b"\xe8" and site + 5 + int.from_bytes(img.read(site + 1, 4), "little", signed=True) == va, "caller")
        windows.append(dict(start=va, end=va + n, deserializer=deser, call_site=site, symbol=name, offset=len(pool), length=n,
                            body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(tb).hexdigest(),
                            raw_equal_bytes=res["raw_equal_bytes"], relocation_qualified=True, relocations=rel))
        pool += body
    return dict(target_sha256=hashlib.sha256(img.raw).hexdigest(), window_count=len(windows),
                total_bytes=sum(w["length"] for w in windows), total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
                bodies_sha256=hashlib.sha256(pool).hexdigest(), windows=windows), pool


LAYOUT = {0x2b5d5d0: "[u8; 20], 200-byte plain value", 0x2b5f7b0: "[u8; 20], 200-byte plain value",
          0x2b4fbe0: "20-byte two-field key, 64-byte plain value ending in bool + u8",
          0x4704120: "20-byte two-field key, 64-byte plain value ending in bool + u8"}


def shard(c):
    out, first = [], {}
    for i, w in enumerate(c["windows"]):
        twin = first.setdefault(w["body_sha256"], w["start"])
        note = "" if twin == w["start"] else "; same compiled body as %#x, a copy in another unit" % twin
        out.append(dict(id="node115-foundation-dupkey-p05-%x" % w["start"], target="node115", component="foundation",
                        label=("MapVisitor::visit_seq (duplicate-key IndexMap<%s>, %s SeqAccess called from %#x) (%#x) "
                               "[layout stand-in types%s]" % (LAYOUT[w["start"]], w["deserializer"], w["call_site"], w["start"], note)),
                        source_kind="Independent Rust 1.95.0 rebuild (harness/, cargo --release, thin LTO, jemalloc)",
                        start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
                        boundary_basis="Complete #115 .eh_frame FDE and compiled function of equal length",
                        evidence=REL + "/census.json",
                        source=dict(path=REL + "/bodies.bin", encoding="binary", offset=w["offset"], length=w["length"],
                                    body_sha256=w["body_sha256"]),
                        relocations=dict(path=REL + "/census.json", pointer=["windows", i, "relocations"])))
    return dict(schema_version=1, windows=out)


def check(c, pool, img):
    byte_progress.require(hashlib.sha256(pool).hexdigest() == c["bodies_sha256"], "bodies drift")
    byte_progress.require(json.loads(SHARD.read_text()) == shard(c), "shard drift")
    rejected = 0
    for w in c["windows"]:
        body = pool[w["offset"]:w["offset"] + w["length"]]
        tb = img.read(w["start"], w["length"])
        byte_progress.require(img.ends[w["start"]] == w["end"], "FDE extent")
        byte_progress.require(hashlib.sha256(tb).hexdigest() == w["target_body_sha256"], "target drift")
        res = byte_progress.compare(body, tb, w["relocations"])
        byte_progress.require(res["relocation_qualified"] and res["raw_equal_bytes"] == w["raw_equal_bytes"], "body mismatch")
        mask = {r["offset"] + k for r in w["relocations"] for k in range(-2, 4)}
        for i in range(len(body)):
            if i in mask:
                continue
            bad = bytearray(body)
            bad[i] ^= 0xff
            try:
                ok = byte_progress.compare(bytes(bad), tb, w["relocations"])["relocation_qualified"]
            except BaseException:
                ok = False
            byte_progress.require(not ok, "control accepted at %d" % i)
            rejected += 1
        print("%#x %d B raw equal %d relocation fields %d, %d single-byte controls rejected" % (
            w["start"], w["length"], w["raw_equal_bytes"], len(w["relocations"]), rejected))
        rejected = 0
    print("windows %d bytes %d raw equal %d" % (c["window_count"], c["total_bytes"], c["total_raw_equal_bytes"]))


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-node115-foundation-dupkey-visitors-p05/verify.py --build --write', 'rebuild equals census', '0x2b4fbe0 1260 B raw equal 1152 relocation fields 26, 1104 single-byte controls rejected', '0x2b5d5d0 839 B raw equal 749 relocation fields 22, 707 single-byte controls rejected', '0x2b5f7b0 1023 B raw equal 912 relocation fields 27, 861 single-byte controls rejected', '0x4704120 1260 B raw equal 1152 relocation fields 26, 1104 single-byte controls rejected', 'windows 4 bytes 4382 raw equal 3965', 'OK', '$ python3 -B research/work-items/RE-001-node115-foundation-dupkey-visitors-p05/verify.py --build', 'rebuild equals census', '0x2b4fbe0 1260 B raw equal 1152 relocation fields 26, 1104 single-byte controls rejected', '0x2b5d5d0 839 B raw equal 749 relocation fields 22, 707 single-byte controls rejected', '0x2b5f7b0 1023 B raw equal 912 relocation fields 27, 861 single-byte controls rejected', '0x4704120 1260 B raw equal 1152 relocation fields 26, 1104 single-byte controls rejected', 'windows 4 bytes 4382 raw equal 3965', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    img = Image()
    if a.build:
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as t:
            c, pool = census(build(t), img)
        if a.write:
            (HERE / "census.json").write_text(json.dumps(c, indent=1) + "\n")
            (HERE / "bodies.bin").write_bytes(pool)
            SHARD.write_text(json.dumps(shard(c), separators=(",", ":")) + "\n")
        byte_progress.require(json.loads((HERE / "census.json").read_text()) == c, "rebuild drift")
        print("rebuild equals census")
    check(json.loads((HERE / "census.json").read_text()), (HERE / "bodies.bin").read_bytes(), img)
    print("OK")


if __name__ == "__main__":
    main()
