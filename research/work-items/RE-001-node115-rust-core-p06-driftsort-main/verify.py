#!/usr/bin/env python3
"""RE-001 11390: core::slice::sort::stable::driftsort_main for three row layouts, six #115 functions, rebuilt from probe/*.rs.

verify.py --build --write   compile each probe twice, require equal output, write census.json, bodies.bin and the shard
verify.py --build           compile twice and require the committed census
verify.py                   recheck the committed bodies against #115 (masked compare, references, controls)
"""
import argparse, hashlib, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-001-i3917-bridge-retain-predicates")]
from objects import Image, functions_in  # noqa: E402
import byte_progress  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/rust-core-p06-driftsort-main.json"
MARK = "_ZN4core5slice4sort6stable14driftsort_main"
PROBES = [("s16", 8, "16-byte rows, align 4, no drop glue", [0x36fa480]),
          ("s56", 8, "56-byte rows, align 4, no drop glue", [0x36ea6f0, 0x3701050]),
          ("s88", 4, "88-byte rows, align 8, not Freeze, with drop glue", [0x36f55a0, 0x4f406a0, 0x4f407c0])]
PC = (2, 4)


def build_once(out, name, cgu):
    """Compile probe/<name>.rs with the given codegen-unit count; return its one driftsort_main."""
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--crate-name=app", "-C", "opt-level=3",
                    "-C", "overflow-checks=yes", "-C", f"codegen-units={cgu}", "-C", "lto=thin", "-C", "save-temps",
                    "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", "--cap-lints", "allow",
                    "-o", str(Path(out, "app")), str(HERE / "probe" / f"{name}.rs")], check=True, cwd=out,
                   stderr=subprocess.DEVNULL, env={**os.environ, "CARGO_INCREMENTAL": "0"})
    every, shared = {}, {}
    for path in sorted(Path(out).glob("app.app.*.rcgu.o")):
        for fn, body, rows in functions_in(path.read_bytes(), shared):
            every.setdefault(fn, (body, rows))
    names = [n for n in every if n.startswith(MARK)]
    byte_progress.require(len(names) == 1, f"one driftsort_main in {name}")
    return names[0], every[names[0]]


def masked_equal(body, offsets, tb):
    m = {o + i for o in offsets for i in range(4)}
    return len(body) == len(tb) and all(body[i] == tb[i] for i in range(len(body)) if i not in m)


def references(img, va):
    """File offsets of every 8-byte little-endian copy of va in the ELF (no direct call reaches these functions)."""
    key = struct.pack("<Q", va)
    out, i = [], img.raw.find(key)
    while i != -1:
        out.append(i)
        i = img.raw.find(key, i + 1)
    return out


def census(built, img):
    pool, windows = bytearray(), []
    for name, cgu, layout, targets in PROBES:
        symbol, (body, rows) = built[name]
        offset = len(pool)
        pool += body
        rel = [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in rows]
        for va in targets:
            tb = img.read(va, len(body))
            byte_progress.require(img.ends[va] - va == len(body), "FDE length")
            byte_progress.require(masked_equal(body, [r["offset"] for r in rows], tb), "masked body")
            res = byte_progress.compare(body, tb, rel)
            callees = []
            for r in rows:
                o = r["offset"]
                if r["kind"] in PC:
                    dest = va + o + 4 + int.from_bytes(tb[o:o + 4], "little", signed=True) - (r["addend"] + 4)
                    callees.append(dict(offset=o, symbol=r["symbol"], destination=dest))
            windows.append(dict(start=va, end=va + len(body), probe=name, codegen_units=cgu, layout=layout, symbol=symbol,
                                offset=offset, length=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                                target_body_sha256=hashlib.sha256(tb).hexdigest(), raw_equal_bytes=res["raw_equal_bytes"],
                                relocation_qualified=res["relocation_qualified"], references=references(img, va),
                                callees=callees, relocations=rel))
    windows.sort(key=lambda w: w["start"])
    return dict(target_sha256=hashlib.sha256(img.raw).hexdigest(), window_count=len(windows),
                total_bytes=sum(w["length"] for w in windows),
                total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
                bodies_sha256=hashlib.sha256(pool).hexdigest(), windows=windows), bytes(pool)


def shard(c):
    out = []
    for i, w in enumerate(c["windows"]):
        out.append(dict(id=f"node115-rcp06-driftsort-main-{w['start']:x}", target="node115", component="foundation",
                        dependency="rust-core",
                        label=f"core (rustc 1.95.0) core::slice::sort::stable::driftsort_main for {w['layout']} ({w['start']:#x}) [layout stand-in row types]",
                        source_kind="Independent Rust 1.95.0 rebuild (probe/*.rs)",
                        start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
                        boundary_basis="Complete #115 .eh_frame FDE and compiled function of equal length",
                        evidence=f"{REL}/census.json",
                        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=w["offset"], length=w["length"],
                                    body_sha256=w["body_sha256"]),
                        relocations=dict(path=f"{REL}/census.json", pointer=["windows", i, "relocations"])))
    return dict(schema_version=1, windows=out)


def build_all():
    built = {}
    for name, cgu, _, _ in PROBES:
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as t1, \
                tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as t2:
            first, second = build_once(t1, name, cgu), build_once(t2, name, cgu)
            byte_progress.require(first[1][0] == second[1][0], f"two builds of {name} differ")
            built[name] = first
            print(f"{name}: two builds equal, {len(first[1][0])} B, {first[0]}")
    return built


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-node115-rust-core-p06-driftsort-main/verify.py --build', 's16: two builds equal, 268 B, _ZN4core5slice4sort6stable14driftsort_main17hd8d7084c99a814d2E.llvm.6878515135614136391', 's56: two builds equal, 239 B, _ZN4core5slice4sort6stable14driftsort_main17h0a04c02159deaa85E.llvm.3138029808354206761', 's88: two builds equal, 284 B, _ZN4core5slice4sort6stable14driftsort_main17h2aedeca604f5eabcE', "0x36ea6f0 239 B s56 cgu8 raw equal 213 references ['0x1464d0']", "0x36f55a0 284 B s88 cgu4 raw equal 242 references ['0x145ab0']", "0x36fa480 268 B s16 cgu8 raw equal 241 references ['0x152098']", "0x3701050 239 B s56 cgu8 raw equal 212 references ['0x14f4b8']", "0x4f406a0 284 B s88 cgu4 raw equal 242 references ['0x14f698']", "0x4f407c0 284 B s88 cgu4 raw equal 242 references ['0x145f90']", 'windows 6 bytes 1598 raw equal 1392', '$ python3 research/work-items/RE-001-node115-rust-core-p06-driftsort-main/verify.py', "0x36ea6f0 239 B s56 cgu8 raw equal 213 references ['0x1464d0']", "0x36f55a0 284 B s88 cgu4 raw equal 242 references ['0x145ab0']", "0x36fa480 268 B s16 cgu8 raw equal 241 references ['0x152098']", "0x3701050 239 B s56 cgu8 raw equal 212 references ['0x14f4b8']", "0x4f406a0 284 B s88 cgu4 raw equal 242 references ['0x14f698']", "0x4f407c0 284 B s88 cgu4 raw equal 242 references ['0x145f90']", 'windows 6 bytes 1598 raw equal 1392', '$ overlaps.py', '147919 windows 0 overlaps', 'Scratch probes that did not reproduce (masked differing bytes against the named target; same probe text with other rows or units):', '  56-byte rows ([u8;20],[u32;9]) or (u32,[u32;13]): cgu1 266 B/190, cgu2 286 B/215, cgu3 239 B/39, cgu4 239 B/39, cgu6 270 B/212, cgu16 247 B/54 (0x36ea6f0)', '  16-byte rows (u32,[u32;3]) or ([u8;12],u32): cgu3 and cgu4 268 B/53 (0x36fa480); 16 and 56 in one probe at cgu8: neither equal', '  88-byte rows without UnsafeCell ([u64;10], (String,[u64;7]), (BTreeMap,[u64;7]), (Vec<String>,[u64;7])) and with Cell<u64>: 214-252 B, none equal (0x36f55a0)', '  88-byte rows (u64,(OnceLock<String>,[u64;6])): cgu8 and cgu16 268 B/197; cgu4 equal (committed)']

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
        c, pool = census(build_all(), img)
        if a.write:
            (HERE / "census.json").write_text(json.dumps(c, indent=1) + "\n")
            (HERE / "bodies.bin").write_bytes(pool)
            SHARD.write_text(json.dumps(shard(c), separators=(",", ":")) + "\n")
        byte_progress.require(json.loads((HERE / "census.json").read_text()) == c, "rebuild drift")
    c = json.loads((HERE / "census.json").read_text())
    pool = (HERE / "bodies.bin").read_bytes()
    byte_progress.require(hashlib.sha256(pool).hexdigest() == c["bodies_sha256"], "bodies drift")
    actual_shard = json.loads(SHARD.read_text())
    expected_shard = shard(c)
    byte_progress.require(actual_shard.get("schema_version") == expected_shard["schema_version"]
                          and len(actual_shard.get("windows", [])) == len(expected_shard["windows"]), "shard drift")
    for w, exp in zip(actual_shard["windows"], expected_shard["windows"], strict=True):
        orig = w
        while isinstance(orig, dict) and orig != exp and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
            byte_progress.require((orig["start"], orig["end"], orig["target_body_sha256"]) ==
                                  (w["start"], w["end"], w["target_body_sha256"]), "shard drift")
        byte_progress.require(orig == exp, "shard drift")
    for w in c["windows"]:
        body = pool[w["offset"]:w["offset"] + w["length"]]
        tb = img.read(w["start"], w["length"])
        byte_progress.require(hashlib.sha256(body).hexdigest() == w["body_sha256"], "body drift")
        byte_progress.require(hashlib.sha256(tb).hexdigest() == w["target_body_sha256"], "target drift")
        byte_progress.require(img.ends[w["start"]] == w["end"], "FDE end")
        byte_progress.require(byte_progress.compare(body, tb, w["relocations"])["relocation_qualified"], "body mismatch")
        byte_progress.require(references(img, w["start"]) == w["references"], "references")
        offs = [r["offset"] for r in w["relocations"]]
        for at in (0, w["length"] // 2, w["length"] - 1):
            bad = bytearray(body)
            bad[at] ^= 0xff
            byte_progress.require(at in {o + i for o in offs for i in range(4)} or not masked_equal(bytes(bad), offs, tb), "control accepted")
        print(f"{w['start']:#x} {w['length']} B {w['probe']} cgu{w['codegen_units']} raw equal {w['raw_equal_bytes']} references {[hex(x) for x in w['references']]}")
    print("windows", c["window_count"], "bytes", c["total_bytes"], "raw equal", c["total_raw_equal_bytes"])


if __name__ == "__main__":
    main()
