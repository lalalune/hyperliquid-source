"""RE-001 3906: drop glue of a lock-registered shared struct (u64, 8-byte Copy value, Registered, Tail) at 0x2ddeb60.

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
SHARD = ROOT / "research/byte-windows/foundation-lock-shared-drop.json"
SYMBOL = "drop_in_place::<Shared<u64>>"
MARK = "_ZN4core3ptr44drop_in_place$LT$main..Shared$LT$u64$GT$$GT$"
TARGETS = [0x2ddeb60]
CALLERS = {0x2ddeb60: [0x2e3858d]}
OWNER = {0x2ddeb60: "evm-rpc"}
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
    byte_progress.require(len(names) == 1, "one drop_in_place::<Shared<u64>>")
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
        out.append(dict(id="node115-fp-lock-shared-drop-%x" % start, target="node115", component=w["component"],
                        label=("drop_in_place of a lock-registered shared struct (u64, 8-byte Copy value, lock-registry "
                               "Registered at +0x10 removed through 0x15516f0, tail at +0x38 dropped by 0x2dd79c0), "
                               "called from %s (%#x) [layout stand-in types]" % (sites, start)),
                        source_kind="Independent Rust 1.95.0 rebuild (build.sh, main.rs, up.rs)",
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


EXPECTED_CENSUS_EXACT = {'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'window_count': 1, 'total_bytes': 65, 'total_raw_equal_bytes': 45, 'bodies_sha256': '5873f0c89d5fa05021e845e820e06b3564ee4ea36992a4cd5e58b0702b73012b', 'windows': [{'start': 48098144, 'end': 48098209, 'component': 'evm-rpc', 'call_sites': [48465293], 'symbol': 'drop_in_place::<Shared<u64>>', 'offset': 0, 'length': 65, 'body_sha256': '5873f0c89d5fa05021e845e820e06b3564ee4ea36992a4cd5e58b0702b73012b', 'target_body_sha256': 'f134ba40988a38d155db388c6bafb75da463adac88f995f8c507f509c097e842', 'raw_equal_bytes': 45, 'relocation_qualified': True, 'callees': [{'offset': 13, 'kind': 9, 'symbol': '_ZN56_$LT$up..Registered$u20$as$u20$core..ops..drop..Drop$GT$4drop17hde4b0dfe7ec08ee3E', 'got_slot': 105779336, 'destination': 22353648}, {'offset': 32, 'kind': 4, 'symbol': '.text._ZN4core3ptr31drop_in_place$LT$main..Tail$GT$17h4bc6fde4f43f55dfE', 'destination': 48069056}, {'offset': 47, 'kind': 4, 'symbol': '.text._ZN4core3ptr31drop_in_place$LT$main..Tail$GT$17h4bc6fde4f43f55dfE', 'destination': 48069056}, {'offset': 55, 'kind': 4, 'symbol': '_Unwind_Resume', 'destination': 104794704}, {'offset': 61, 'kind': 9, 'symbol': '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup', 'got_slot': 105772224, 'destination': 23596203}], 'relocations': [{'offset': 13, 'width': 4, 'kind': 9, 'addend': -4}, {'offset': 32, 'width': 4, 'kind': 4, 'addend': -4}, {'offset': 47, 'width': 4, 'kind': 4, 'addend': -4}, {'offset': 55, 'width': 4, 'kind': 4, 'addend': -4}, {'offset': 61, 'width': 4, 'kind': 9, 'addend': -4}]}]}

def census_exact_mismatch(value):
    return None if value == EXPECTED_CENSUS_EXACT else 'census.json'

EXPECTED_OFFLINE_EXACT = ['$ python3 verify.py --build', 'two builds equal', '0x2ddeb60 65 B raw equal 45 relocation fields 5, 45 single-byte controls rejected outside them; callees +0xd:0x15516f0(GOT 0x64e1088):external +0x20:0x2dd79c0:external +0x2f:0x2dd79c0:external +0x37:0x63f0a50:external +0x3d:0x1680cab(GOT 0x64df4c0):external', 'windows 1 bytes 65 raw equal 45', '$ python3 verify.py', '0x2ddeb60 65 B raw equal 45 relocation fields 5, 45 single-byte controls rejected outside them; callees +0xd:0x15516f0(GOT 0x64e1088):external +0x20:0x2dd79c0:external +0x2f:0x2dd79c0:external +0x37:0x63f0a50:external +0x3d:0x1680cab(GOT 0x64df4c0):external', 'windows 1 bytes 65 raw equal 45']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if census_exact_mismatch(__import__('json').loads((_packet / 'census.json').read_text())):
        raise SystemExit('census.json exact mismatch')
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

def main():
    _exact_packet_check()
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
