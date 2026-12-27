"""RE-001 #3906: crit_msg_state configuration payload 0x15444d0 of node #115.

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds, each under its own empty CARGO_HOME, both
                          equal to the committed outputs; source controls that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The target is parsed as data and never executed. Bodies stay unlinked: destinations are read from
#115 and checked, not placed.
"""
import argparse
import copy
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

WINDOWS = [dict(va=0x15444d0, symbol=r"10lazy_mutex\w*7Tracked\w*8crit_msg5State\w*9configure0E4call", callees={
    r"^parking_lot_lock_slow$": 0x5bb59d0, r"^parking_lot_unlock_slow$": 0x5bb5650,
    r"5chain\w*7Display3fmt": 0x1778c60, r"6format12format_inner": 0x141e3a0, r"9panicking5panic$": 0x1680e60,
    r"7raw_vec12handle_error": 0x141e264, r"13drop_in_placeNCNv\w*9configure0E": 0x154f890,
    r"^_rjem_malloc$": 0x6355830, r"^_rjem_sdallocx$": 0x635de30, r"^memcpy$": "memcpy",
    r"16panic_in_cleanup": 0x1680cab, r"_Unwind_Resume": fp.UNWIND_RESUME})]
CONTROLS = [("lock slow paths not cold", ["neg_warm_slow"], (0x15444d0,)),
            ("mutex value before the lock byte", ["neg_mutex_order"], (0x15444d0,)),
            ("Option<String> drop glue not address-taken in the unit", ["neg_no_vtable"], (0x15444d0,)),
            ("assertion after the role tag", ["neg_check_late"], (0x15444d0,))]
BITS = [(0, 0), (0x0d, 3), (0x20, 1), (0x48, 5), (0x70, 7), (0x90, 2), (0xc0, 4), (0xf0, 6)]


class Obj(fp.Obj):
    def operand(self, code, sym, add):
        """In a mergeable constant section a field addresses one entry, not the rest of the section."""
        d, sec = super().operand(code, sym, add), sym[2]
        if d and not sym[4] and self.sh[sec][2] & 0x10 and self.sh[sec][9]:
            d["bytes"] = d["bytes"][:2 * self.sh[sec][9]]
        return d


def named(obj):
    """Calls to local functions use section symbols; with one function per section, give them its name."""
    owner = {s[2]: s[0] for s in obj.syms if s[1] == 2 and s[4]}
    obj.syms = [(owner.get(s[2], ""), *s[1:]) if s[1] == 3 else s for s in obj.syms]
    return obj


def rustc(tmp, edition, *args):
    cmd = ["rustc", "+1.95.0", f"--edition={edition}", *fp.FLAGS[1:], *map(str, args)]
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(cfg):
    cfg = [x for c in cfg for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp, ext = Path(tmp), ["-L", tmp]
        for name in ("jem_shim", "chain", "crit"):
            rustc(tmp, "2021", "--crate-type=rlib", f"--crate-name={name}", "-Ccodegen-units=16", *cfg, *ext,
                  HERE / f"harness/{name}.rs")
            ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
        # The allocator entry points stay undefined; the linked file is discarded.
        rustc(tmp, "2021", "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps", *cfg,
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, HERE / "harness/main.rs")
        objs = [o.read_bytes() for o in sorted(tmp.glob("*.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in named(Obj(o)).functions() if "7Tracked" in f[0]]


def chosen(funcs):
    return lambda w: fp.pick(funcs, w)


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=[*fp.FLAGS, "-Clto=thin"], records=recs, total=total)


def committed(blob, recs):
    def get(w):
        r = next(x for x in recs if x["start"] == w["va"])
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        return r["compiled_symbol"], body, [dict(x, data=d) for x, d in zip(r["relocations"], r["operand_data"])]
    return get


def rejected(call, what):
    try:
        call()
    except SystemExit as e:
        print(f"NEGATIVE {what} rejected: {str(e)[:110]}")
        return
    raise SystemExit(f"FAIL: {what} accepted")


def check(t):
    old, blob = json.loads((HERE / "records.json").read_text()), (HERE / "bodies.bin").read_bytes()
    recs, out = fp.records(t, WINDOWS, committed(blob, old["records"]))
    fp.check(fp.stable(document(recs, out)) == fp.stable(old) and out == blob, "records differ")
    for r in recs:
        print(f"OK {r['start']:#x} {r['bytes']} B, {r['non_relocation_bytes']} non-relocation bytes equal, "
              f"{r['raw_equal_bytes']} raw-equal, {len(r['relocations'])} relocations")
        for d in r["destinations"]:
            print("   ", " ".join(f"{k}={v}" for k, v in d.items()))
    print("CHECK OK:", json.dumps(old["total"]))
    return old, blob


def self_test(t):
    old, blob = check(t)
    n = 0
    for w, r in zip(WINDOWS, old["records"]):
        va, size = w["va"], r["bytes"]
        fields = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + x["width"])}
        for off, bit in BITS:
            while off in fields:
                off += 1
            bad = bytearray(blob)
            bad[r["source_offset"] + off] ^= 1 << bit
            rejected(lambda: fp.records(t, [w], committed(bytes(bad), old["records"])), f"{va:#x} bit {bit} at +{off:#x}")
        body = t.at(va, size)
        for x in r["relocations"]:
            if x["kind"] in (fp.PC32, fp.PLT32) and body[x["offset"] - 1] in (0xE8, 0xE9):
                dest = va + x["offset"] + 4 + struct.unpack_from("<i", body, x["offset"])[0]
                fp.check(dest in t.ends or dest == fp.UNWIND_RESUME, f"E8/E9 destination {dest:#x} is not an FDE start")
                n += 1
        fp.check(va + size == t.ends[va], "exact .eh_frame extent")
    bad = copy.deepcopy(old["records"])
    bad[0]["relocations"][0]["offset"] += 1
    rejected(lambda: fp.records(t, WINDOWS[:1], committed(blob, bad)), "relocation shifted by one byte")
    print(f"SELF-TEST OK: {len(WINDOWS) * len(BITS)} bit controls, {n} E8/E9 destinations at FDE starts")


def rebuild(t, write=False):
    # rustc is called directly; an empty CARGO_HOME shows no registry crate can be involved.
    with tempfile.TemporaryDirectory() as home:
        os.environ["CARGO_HOME"] = home
        with ThreadPoolExecutor(4) as ex:
            built = list(ex.map(build, [[], []] + [c[1] for c in CONTROLS]))
        fp.check(not any(Path(home).iterdir()), "CARGO_HOME stayed empty")
    outs = [fp.records(t, WINDOWS, chosen(f)) for f in built[:2]]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    doc = document(*outs[0])
    if write:
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text())
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for (label, _, vas), funcs in zip(CONTROLS, built[2:]):
        for w in WINDOWS:
            if w["va"] in vas:
                rejected(lambda: fp.records(t, [w], chosen(funcs)), f"source control ({label}) {w['va']:#x}")
    print("REBUILD OK: two identical builds, 0 registry crates")


EXPECTED_OFFLINE_LOG_EXACT = ['OK 0x15444d0 1211 B, 1079 non-relocation bytes equal, 1084 raw-equal, 33 relocations', '    offset=80 destination=0x64df508 got=memcpy registered=None', '    offset=126 destination=0x15ebba0 unchecked_data=True', '    offset=143 destination=0x64e0f30 got=0x1778c60 registered=node115-fp-w4-1778c60', '    offset=160 destination=0x15433a0 unchecked_data=True', '    offset=182 destination=0x43566f equal_data_bytes=24', '    offset=198 destination=0x64df6e8 got=0x141e3a0 registered=node115-thinlto-141e3a0', '    offset=218 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=275 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=334 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=397 destination=0x64df498 got=0x141e264 registered=node115-std-141e264', '    offset=417 destination=0x64df480 got=0x6355830 registered=node115-native-w3-tls-0315', '    offset=444 destination=0x64df508 got=memcpy registered=None', '    offset=453 destination=0x64df480 got=0x6355830 registered=node115-native-w3-tls-0315', '    offset=543 destination=0x456a60 equal_data_bytes=16', '    offset=551 destination=0x454290 equal_data_bytes=16', '    offset=675 destination=0x456360 equal_data_bytes=16', '    offset=683 destination=0x453360 equal_data_bytes=16', '    offset=908 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=939 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=981 destination=0x64e01f8 got=0x5bb59d0 registered=node115-timed-acquire-5bb59d0', '    offset=1009 destination=0x465b3f equal_data_bytes=61', '    offset=1016 destination=0x63fc1e8 unchecked_data=True', '    offset=1027 destination=0x64df730 got=0x1680e60 registered=node115-std-1680e60', '    offset=1040 destination=0x64e0f38 got=0x5bb5650 registered=node115-thinlto-5bb5650', '    offset=1066 destination=0x64df498 got=0x141e264 registered=node115-std-141e264', '    offset=1079 destination=0x154f890 registered=node115-w20-unattributed-a-154f890', '    offset=1087 destination=0x63f0a50 registered=None', '    offset=1109 destination=0x154f890 registered=node115-w20-unattributed-a-154f890', '    offset=1139 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=1165 destination=0x64df4a0 got=0x635de30 registered=node115-native-w3-tls-0320', '    offset=1188 destination=0x63f0a50 registered=None', '    offset=1199 destination=0x64e0f38 got=0x5bb5650 registered=node115-thinlto-5bb5650', '    offset=1207 destination=0x64df4c0 got=0x1680cab registered=node115-std-1680cab', 'CHECK OK: {"windows": 1, "bytes": 1211, "relocations": 33}', 'NEGATIVE 0x15444d0 bit 0 at +0x0 rejected: FAIL: 0x15444d0: non-relocation differences at [0]', 'NEGATIVE 0x15444d0 bit 3 at +0xd rejected: FAIL: 0x15444d0: non-relocation differences at [13]', 'NEGATIVE 0x15444d0 bit 1 at +0x20 rejected: FAIL: 0x15444d0: non-relocation differences at [32]', 'NEGATIVE 0x15444d0 bit 5 at +0x48 rejected: FAIL: 0x15444d0: non-relocation differences at [72]', 'NEGATIVE 0x15444d0 bit 7 at +0x70 rejected: FAIL: 0x15444d0: non-relocation differences at [112]', 'NEGATIVE 0x15444d0 bit 2 at +0x93 rejected: FAIL: 0x15444d0: non-relocation differences at [147]', 'NEGATIVE 0x15444d0 bit 4 at +0xc0 rejected: FAIL: 0x15444d0: non-relocation differences at [192]', 'NEGATIVE 0x15444d0 bit 6 at +0xf0 rejected: FAIL: 0x15444d0: non-relocation differences at [240]', 'NEGATIVE relocation shifted by one byte rejected: FAIL: 0x15444d0: non-relocation differences at [80]', 'SELF-TEST OK: 8 bit controls, 4 E8/E9 destinations at FDE starts', 'NEGATIVE source control (lock slow paths not cold) 0x15444d0 rejected: FAIL: 0x15444d0: compiled 1204 B, FDE 1211 B', 'NEGATIVE source control (mutex value before the lock byte) 0x15444d0 rejected: FAIL: 0x15444d0: compiled 1227 B, FDE 1211 B', 'NEGATIVE source control (Option<String> drop glue not address-taken in the unit) 0x15444d0 rejected: FAIL: 0x15444d0: compiled 1240 B, FDE 1211 B', 'NEGATIVE source control (assertion after the role tag) 0x15444d0 rejected: FAIL: 0x15444d0: compiled 1191 B, FDE 1211 B', 'REBUILD OK: two identical builds, 0 registry crates']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for f in ("--check", "--self-test", "--rebuild", "--write"):
        ap.add_argument(f, action="store_true")
    a, t = ap.parse_args(), fp.Target()
    if a.write:
        rebuild(t, write=True)
    if a.self_test:
        self_test(t)
    elif not a.rebuild and not a.write or a.check:
        check(t)
    if a.rebuild:
        rebuild(t)


if __name__ == "__main__":
    main()
