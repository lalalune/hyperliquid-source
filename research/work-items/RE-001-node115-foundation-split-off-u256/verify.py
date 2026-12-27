"""RE-001 3906: L1Map::split_off over 64-byte rows with a U256 key, and its VecDeque::partition_point, rebuilt.

verify.py --build --write   compile the probe twice, require equal output, write census.json, bodies.bin and the shard
verify.py --build           compile twice and require the committed census
verify.py                   recheck the committed bodies against #115 (masked compare, callees, controls)
"""
import argparse, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-001-i3917-bridge-retain-predicates")]
from objects import Image, functions_in  # noqa: E402
import byte_progress  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/foundation-split-off-u256.json"
PC = (2, 4)
ROLES = [
    ("split_off", "14split_off_u25618L1Map$LT$K$C$V$GT$9split_off17h", None,
     "L1Map<U256, 32-byte value>::split_off, 64-byte rows", {0x2dd20c0: [0x29a9729], 0x4de50a0: [0x5604ab8, 0x5608aa3]}),
    ("partition_point", "VecDeque$LT$T$C$A$GT$15partition_point17h", "rust-alloc",
     "alloc (rustc-1.95.0-sysroot) VecDeque<(U256, 32-byte value)>::partition_point(|(k, _)| k < key)",
     {0x24c4c30: [0x2dd2174], 0x57f3400: [0x4de5154]}),
]


def build_once(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--bins"], check=True, cwd=HERE,
                   stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   env={**os.environ, "CARGO_TARGET_DIR": out, "CARGO_INCREMENTAL": "0", "RUSTFLAGS": "-Csave-temps"})
    every, shared = {}, {}
    for path in sorted(Path(out, "release/deps").glob("probe-*.rcgu.o")):
        for name, body, rows in functions_in(path.read_bytes(), shared):
            every.setdefault(name, (body, rows))
    return every


def pick(every, mark):
    names = [n for n in every if mark in n and ".llvm." not in n]
    byte_progress.require(len(names) == 1, "one symbol for " + mark)
    return names[0]


def masked_equal(body, offsets, tb):
    m = {o + i for o in offsets for i in range(4)}
    return len(body) == len(tb) and all(body[i] == tb[i] for i in range(len(body)) if i not in m)


def census(every, img):
    pool, windows = bytearray(), []
    for role, mark, dep, label, targets in ROLES:
        sym = pick(every, mark)
        body, rows = every[sym]
        offset = len(pool)
        pool += body
        for va, sites in targets.items():
            tb = img.read(va, len(body))
            byte_progress.require(img.ends[va] - va == len(body), "FDE length")
            byte_progress.require(masked_equal(body, [r["offset"] for r in rows], tb), "masked body")
            for s in sites:
                byte_progress.require(img.read(s, 1) == b"\xe8" and s + 5 + int.from_bytes(img.read(s + 1, 4), "little", signed=True) == va, "caller")
            rel = [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in rows]
            res = byte_progress.compare(body, tb, rel)
            calls = []
            for r in rows:
                o = r["offset"]
                if r["kind"] not in PC:
                    continue
                dest = va + o + 4 + int.from_bytes(tb[o:o + 4], "little", signed=True) - (r["addend"] + 4)
                row = dict(offset=o, symbol=r["symbol"], destination=dest)
                if r["symbol"] in every:
                    cb, cr = every[r["symbol"]]
                    row["callee_length"] = len(cb)
                    row["target_fde_length"] = img.ends.get(dest, 0) - dest
                    row["callee_equal"] = row["target_fde_length"] == len(cb) and masked_equal(
                        cb, [x["offset"] for x in cr], img.read(dest, len(cb)))
                calls.append(row)
            windows.append(dict(role=role, dependency=dep, label=label, start=va, end=va + len(body), call_sites=sites,
                                symbol=sym, offset=offset, length=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                                target_body_sha256=hashlib.sha256(tb).hexdigest(), raw_equal_bytes=res["raw_equal_bytes"],
                                relocation_qualified=res["relocation_qualified"], callees=calls, relocations=rel))
    return dict(target_sha256=hashlib.sha256(img.raw).hexdigest(), window_count=len(windows),
                total_bytes=sum(w["length"] for w in windows), total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
                bodies_sha256=hashlib.sha256(pool).hexdigest(), windows=windows), bytes(pool)


def shard(c):
    out = []
    for i, w in enumerate(c["windows"]):
        e = dict(id=f"node115-fp-split-off-u256-{w['start']:x}", target="node115", component="foundation")
        if w["dependency"]:
            e["dependency"] = w["dependency"]
        e.update(label=f"{w['label']} ({w['start']:#x}) [layout stand-in value type]",
                 source_kind="sysroot-crate rebuild" if w["dependency"] else "Independent Rust 1.95.0 rebuild (probe src/)",
                 start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
                 boundary_basis="Complete #115 .eh_frame FDE and compiled function of equal length",
                 evidence=f"{REL}/census.json",
                 source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=w["offset"], length=w["length"],
                             body_sha256=w["body_sha256"]),
                 relocations=dict(path=f"{REL}/census.json", pointer=["windows", i, "relocations"]))
        out.append(e)
    return dict(schema_version=1, windows=out)


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --build', 'two builds equal', '0x2dd20c0 split_off 1318 B raw equal 1239 callees 0x1cd0510:differs 0x1cd0160:equal 0x24c4c30:equal 0x234bbe0:equal 0x2446970:differs 0x234bbe0:equal 0x2446970:differs 0x617363:external 0x6451d08:external 0x642fb90:external 0x2de2c50:external 0x63f0a50:external', '0x4de50a0 split_off 1318 B raw equal 1245 callees 0x4ca4ed0:differs 0x4ca38f0:equal 0x57f3400:equal 0x5b7c730:equal 0x51de5a0:differs 0x5b7c730:equal 0x51de5a0:differs 0x917351:external 0x649cd88:external 0x64a36b8:external 0x4ded500:external 0x63f0a50:external', '0x24c4c30 partition_point 440 B raw equal 440 callees ', '0x57f3400 partition_point 440 B raw equal 440 callees ', 'windows 4 bytes 3516 raw equal 3364', '$ python3 verify.py ', '0x2dd20c0 split_off 1318 B raw equal 1239 callees 0x1cd0510:differs 0x1cd0160:equal 0x24c4c30:equal 0x234bbe0:equal 0x2446970:differs 0x234bbe0:equal 0x2446970:differs 0x617363:external 0x6451d08:external 0x642fb90:external 0x2de2c50:external 0x63f0a50:external', '0x4de50a0 split_off 1318 B raw equal 1245 callees 0x4ca4ed0:differs 0x4ca38f0:equal 0x57f3400:equal 0x5b7c730:equal 0x51de5a0:differs 0x5b7c730:equal 0x51de5a0:differs 0x917351:external 0x649cd88:external 0x64a36b8:external 0x4ded500:external 0x63f0a50:external', '0x24c4c30 partition_point 440 B raw equal 440 callees ', '0x57f3400 partition_point 440 B raw equal 440 callees ', 'windows 4 bytes 3516 raw equal 3364']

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
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as t1, \
                tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as t2:
            first, second = build_once(t1), build_once(t2)
            for _, mark, *_ in ROLES:
                byte_progress.require(first[pick(first, mark)] == second[pick(second, mark)], "two builds differ")
            c, pool = census(first, img)
        if a.write:
            (HERE / "census.json").write_text(json.dumps(c, indent=1) + "\n")
            (HERE / "bodies.bin").write_bytes(pool)
            SHARD.write_text(json.dumps(shard(c), separators=(",", ":")) + "\n")
        byte_progress.require(json.loads((HERE / "census.json").read_text()) == c, "rebuild drift")
        print("two builds equal")
    c = json.loads((HERE / "census.json").read_text())
    pool = (HERE / "bodies.bin").read_bytes()
    byte_progress.require(hashlib.sha256(pool).hexdigest() == c["bodies_sha256"], "bodies drift")
    byte_progress.require(json.loads(SHARD.read_text()) == shard(c), "shard drift")
    for w in c["windows"]:
        body = pool[w["offset"]:w["offset"] + w["length"]]
        tb = img.read(w["start"], w["length"])
        byte_progress.require(hashlib.sha256(tb).hexdigest() == w["target_body_sha256"], "target drift")
        byte_progress.require(byte_progress.compare(body, tb, w["relocations"])["relocation_qualified"], "body mismatch")
        offs = [r["offset"] for r in w["relocations"]]
        mask = {o + i for o in offs for i in range(4)}
        for at in (0, w["length"] // 2, w["length"] - 1):
            bad = bytearray(body)
            bad[at] ^= 0xff
            byte_progress.require(at in mask or not masked_equal(bytes(bad), offs, tb), "control accepted")
        print(f"{w['start']:#x} {w['role']} {w['length']} B raw equal {w['raw_equal_bytes']} callees " + " ".join(
            f"{x['destination']:#x}:{'equal' if x.get('callee_equal') else ('differs' if 'callee_equal' in x else 'external')}"
            for x in w["callees"]))
    print("windows", c["window_count"], "bytes", c["total_bytes"], "raw equal", c["total_raw_equal_bytes"])


if __name__ == "__main__":
    main()
