"""RE-001 3906: drop glue of a gossip connect/bootstrap async state machine at 0x2c83740 and its copy 0x5a3c2b0.

verify.py --build --write   run build.sh twice, require equal output, write census.json, bodies.bin and the shard
verify.py --build           build twice and require the committed census
verify.py                   recheck the committed body against #115 (masked compare, callees, GOT slots, controls)
"""
import argparse, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-001-i3917-bridge-retain-predicates")]
from objects import Image, functions_in  # noqa: E402
import byte_progress  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/node-runtime-gossip-connect-future-drop.json"
SYMBOL = "drop_in_place::<outer::{closure}>"
MARK = "_ZN4core3ptr61drop_in_place$LT$main..outer..$u7b$$u7b$closure$u7d$$u7d$$GT$"
TARGETS = [0x2c83740, 0x5a3c2b0]
CALLERS = {0x2c83740: [0x2ca5a36, 0x2cc4636, 0x2cc6f77, 0x2cc7dc9], 0x5a3c2b0: [0x5a3f2ce, 0x5a5c6cf, 0x5a85291, 0x5a85fa0, 0x5a86061]}
OWNER = {0x2c83740: "node-runtime", 0x5a3c2b0: "node-runtime"}
PC = (2, 4)
GOT = (9, 41, 42)


def build_once(out):
    subprocess.run(["bash", str(HERE / "build.sh"), out], check=True, cwd=ROOT, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env={**os.environ, "CARGO_INCREMENTAL": "0"})
    every, shared = {}, {}
    for path in sorted(Path(out, "first").glob("main.main.*-cgu.*.rcgu.o")):
        for name, body, rows in functions_in(path.read_bytes(), shared):
            every.setdefault(name, (body, rows))
    names = [n for n in every if n.startswith(MARK)]
    byte_progress.require(len(names) == 1, "one drop_in_place::<outer::{closure}>")
    every[SYMBOL] = every[names[0]]
    return every


def masked_equal(body, offsets, tb):
    m = {o + i for o in offsets for i in range(4)}
    return len(body) == len(tb) and all(body[i] == tb[i] for i in range(len(body)) if i not in m)


def census(every, img):
    body, rows = every[SYMBOL]
    windows = []
    for va in TARGETS:
        tb = img.read(va, len(body))
        byte_progress.require(img.ends[va] - va == len(body), "FDE length")
        byte_progress.require(masked_equal(body, [r["offset"] for r in rows], tb), "masked body")
        rel = [dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"]) for r in rows]
        res = byte_progress.compare(body, tb, rel)
        callees = []
        for r in rows:
            o = r["offset"]
            if r["kind"] not in PC + GOT:
                continue
            dest = va + o + 4 + int.from_bytes(tb[o:o + 4], "little", signed=True) - (r["addend"] + 4)
            row = dict(offset=o, kind=r["kind"], symbol=r["symbol"])
            if r["kind"] in GOT:
                row["got_slot"] = dest
                dest = img.dynamic.get(dest)
                byte_progress.require(dest is not None, "GOT slot without a dynamic relocation")
            row["destination"] = dest
            if r["symbol"] in every and isinstance(dest, int):
                cb, cr = every[r["symbol"]]
                row["callee_length"] = len(cb)
                row["target_fde_length"] = img.ends.get(dest, 0) - dest
                row["callee_equal"] = row["target_fde_length"] == len(cb) and masked_equal(
                    cb, [x["offset"] for x in cr], img.read(dest, len(cb)))
            callees.append(row)
        for site in CALLERS[va]:
            byte_progress.require(img.read(site, 1) == b"\xe8" and site + 5 + int.from_bytes(
                img.read(site + 1, 4), "little", signed=True) == va, "caller")
        windows.append(dict(start=va, end=va + len(body), component=OWNER[va], call_sites=CALLERS[va], symbol=SYMBOL,
                            offset=0, length=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                            target_body_sha256=hashlib.sha256(tb).hexdigest(), raw_equal_bytes=res["raw_equal_bytes"],
                            relocation_qualified=res["relocation_qualified"], callees=callees, relocations=rel))
    return dict(target_sha256=hashlib.sha256(img.raw).hexdigest(), window_count=len(windows),
                total_bytes=sum(w["length"] for w in windows),
                total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
                bodies_sha256=hashlib.sha256(body).hexdigest(), windows=windows), body


def shard(c):
    out = []
    for i, w in enumerate(c["windows"]):
        start, sites = w["start"], ", ".join(hex(x) for x in w["call_sites"])
        out.append(dict(id="node115-nr-gossip-connect-future-drop-%x" % start, target="node115", component=w["component"],
                        label=("drop_in_place of a gossip connect/bootstrap async state machine (state byte +0x58, Vec<u32> at 0): "
                               "suspend 3 drops an inner future at +0x60; suspend 4 four nested futures down to a 1176-byte "
                               "future at +0x950 (states +0xe00/+0xdf8/+0xdf0/+0xdea, drop flag +0xde9); suspend 5 a sleep: "
                               "two-Arc handle enum at +0x78 (drop_slow through the GOT) and timer entry at +0x88; called "
                               "from %s, the poll of the future that queries gossip status and connects to peers (%#x)%s "
                               "[layout stand-in types]" % (sites, start, "" if start == TARGETS[0] else "; same compiled body as %#x" % TARGETS[0])),
                        source_kind="Independent Rust 1.95.0 rebuild (build.sh, main.rs, up.rs, je.c)",
                        start=start, end=w["end"], target_body_sha256=w["target_body_sha256"],
                        boundary_basis="Complete #115 .eh_frame FDE and compiled function of equal length",
                        evidence=REL + "/census.json",
                        source=dict(path=REL + "/bodies.bin", encoding="binary", offset=w["offset"], length=w["length"],
                                    body_sha256=w["body_sha256"]),
                        relocations=dict(path=REL + "/census.json", pointer=["windows", i, "relocations"])))
    return dict(schema_version=1, windows=out)


def describe(x):
    d = x["destination"]
    s = "+%#x:%s" % (x["offset"], d if isinstance(d, str) else hex(d))
    if "got_slot" in x:
        s += "(GOT %#x)" % x["got_slot"]
    return s + ":" + ("equal" if x.get("callee_equal") else ("differs" if "callee_equal" in x else "external"))


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-node115-gossip-connect-future-drop/verify.py --build --write', 'two builds equal', '0x2c83740 326 B raw equal 289 relocation fields 11, 282 single-byte controls rejected outside them; callees +0x4c:0x5ce8da0(GOT 0x64dfdc8):external +0x90:0x2ca8130:external +0xaf:0x635de30(GOT 0x64df4a0):external +0xc6:0x5ce86d0(GOT 0x64dfdb8):external +0xd2:0x2ca0790:external +0xe1:0x2c8a330:external +0xef:0x2c8f3f0:external +0x115:0x2ca0790:external +0x11d:0x1680cab(GOT 0x64df4c0):external +0x13a:0x635de30(GOT 0x64df4a0):external +0x142:0x63f0a50:external', '0x5a3c2b0 326 B raw equal 295 relocation fields 11, 282 single-byte controls rejected outside them; callees +0x4c:0x5ce8da0(GOT 0x64dfdc8):external +0x90:0x5a59110:external +0xaf:0x635de30(GOT 0x64df4a0):external +0xc6:0x5ce86d0(GOT 0x64dfdb8):external +0xd2:0x5a52490:external +0xe1:0x5a41000:external +0xef:0x5a44990:external +0x115:0x5a52490:external +0x11d:0x1680cab(GOT 0x64df4c0):external +0x13a:0x635de30(GOT 0x64df4a0):external +0x142:0x63f0a50:external', 'windows 2 bytes 652 raw equal 584', '$ python3 -B research/work-items/RE-001-node115-gossip-connect-future-drop/verify.py', '0x2c83740 326 B raw equal 289 relocation fields 11, 282 single-byte controls rejected outside them; callees +0x4c:0x5ce8da0(GOT 0x64dfdc8):external +0x90:0x2ca8130:external +0xaf:0x635de30(GOT 0x64df4a0):external +0xc6:0x5ce86d0(GOT 0x64dfdb8):external +0xd2:0x2ca0790:external +0xe1:0x2c8a330:external +0xef:0x2c8f3f0:external +0x115:0x2ca0790:external +0x11d:0x1680cab(GOT 0x64df4c0):external +0x13a:0x635de30(GOT 0x64df4a0):external +0x142:0x63f0a50:external', '0x5a3c2b0 326 B raw equal 295 relocation fields 11, 282 single-byte controls rejected outside them; callees +0x4c:0x5ce8da0(GOT 0x64dfdc8):external +0x90:0x5a59110:external +0xaf:0x635de30(GOT 0x64df4a0):external +0xc6:0x5ce86d0(GOT 0x64dfdb8):external +0xd2:0x5a52490:external +0xe1:0x5a41000:external +0xef:0x5a44990:external +0x115:0x5a52490:external +0x11d:0x1680cab(GOT 0x64df4c0):external +0x13a:0x635de30(GOT 0x64df4a0):external +0x142:0x63f0a50:external', 'windows 2 bytes 652 raw equal 584']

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
            byte_progress.require(first[SYMBOL] == second[SYMBOL], "two builds differ")
            c, body = census(first, img)
        if a.write:
            (HERE / "census.json").write_text(json.dumps(c, indent=1) + "\n")
            (HERE / "bodies.bin").write_bytes(body)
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
        masked = {o + i for o in offs for i in range(4)}
        for at in range(w["length"]):
            bad = bytearray(body)
            bad[at] ^= 0xff
            byte_progress.require(at in masked or not masked_equal(bytes(bad), offs, tb), "control accepted")
        for x in w["callees"]:
            if "got_slot" in x:
                byte_progress.require(img.dynamic.get(x["got_slot"]) == x["destination"], "GOT slot drift")
        print("%#x %d B raw equal %d relocation fields %d, %d single-byte controls rejected outside them; callees %s" % (
            w["start"], w["length"], w["raw_equal_bytes"], len(offs), w["length"] - len(masked),
            " ".join(describe(x) for x in w["callees"])))
    print("windows", c["window_count"], "bytes", c["total_bytes"], "raw equal", c["total_raw_equal_bytes"])


if __name__ == "__main__":
    main()
