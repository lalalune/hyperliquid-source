"""Static heartbeat wire-path checks and an unplaced #115 map comparison."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/work-items").is_dir())
V = runpy.run_path(str(ROOT / "research/work-items/RE-005-ser-a-deque-size/verify.py"))
U = V["UNWIND"]
check, digest = V["check"], V["bp"].digest
HELPER = 0x2318720
EXTENTS = {0x232B210: 340, 0x2702800: 856, 0x2CF04A0: 741, 0x2707930: 353,
           0x232B4E0: 885, 0x2DD27C0: 445, 0x2DB0090: 289, 0x232D520: 547,
           0x232CB60: 547, 0x29356C0: 228, HELPER: 312, 0x2E064E0: 232,
           0x2CD7AC0: 229, 0x2CD7D20: 102}
CALLS = {
    0x232B276: 0x2702800, 0x2702817: 0x2CF04A0, 0x27028BE: 0x232CB60,
    0x2702909: 0x2DB0090, 0x2702A84: 0x2784440, 0x2702B06: 0x2447F90,
    0x2702B30: 0x246E3A0, 0x2702B45: 0x2781DA0, 0x2702B4D: 0x63F0A50,
    0x2CF0540: 0x2707930, 0x2CF064F: 0x232B4E0, 0x2CF0760: 0x2E064E0,
    0x2CF0772: 0x2E064E0, 0x2CF077A: 0x63F0A50, 0x2707945: 0x2DD27C0,
    0x27079A7: 0x232B4E0, 0x2DD27D9: 0x232D520, 0x232B4FC: 0x2CD7AC0,
    0x232B64D: 0x2CD7D20, 0x232D53C: 0x2CD7AC0, 0x232CB7C: 0x2CD7AC0,
    0x29356D3: 0x2CD7D20, 0x293570A: 0x2CD7AC0, 0x2DD282A: HELPER,
    0x2DB00BE: HELPER, 0x2DD2869: 0x239F350, 0x2DB00F8: 0x23A87B0,
    0x2DD28CE: 0x24CE380, 0x2DB012B: 0x24CE380,
    0x2DD2928: 0x26C6EF0, 0x2DB015E: 0x26C6EF0,
}
SLOTS = {0x2DB0170: 0x64E8658, 0x2DD293A: 0x64E8670, 0x2CF077F: 0x64DF4C0,
         0x2702B37: 0x64DF4C0, 0x2702B52: 0x64DF4C0}
NAMES = {
    0x5EB0C5: "core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>",
    0x5EB108: "core::option::Option<node::consensus::validator_stakes::ValidatorStakes>",
    0x5EB150: "core::option::Option<alloc::collections::btree::set::BTreeSet<node::consensus::validator::Validator>>",
}


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def edges(read, relative):
    found = {}
    for op, sites in [
        ("e8", CALLS), ("ff15", SLOTS),
        ("488d15", {0x27028B1: 0x29356C0, 0x2DD27CD: 0x29356C0,
                    0x232B2D9: 0x5EB0C5, 0x2CF0676: 0x5EB108}),
        ("488d3d", {0x2CF06FB: 0x5EB150}),
        ("488d05", {0x2CF04D0: 0x451270, 0x2CF04FB: 0x451270}),
        ("488d0d", {0x232B2F6: 0x451270, 0x2CF05E3: 0x451270, 0x2CF0613: 0x451270}),
    ]:
        prefix = bytes.fromhex(op)
        n = len(prefix) + 4
        for site, addr in sites.items():
            code = read(site, n)
            check(code.startswith(prefix), f"opcode {site:#x}")
            check(site + n + struct.unpack("<i", code[-4:])[0] == addr, f"edge {site:#x}")
            found[hex(site)] = hex(addr)
    for site, name in NAMES.items():
        check(read(site, len(name)) == name.encode(), "option name")
    check(struct.unpack("<QII", read(0x451270, 16)) == (0, 0, 1), "option range")
    for site, dest in [(0x2DB00CE, 0x2DB010C), (0x2DD283E, 0x2DD28AF)]:
        code = read(site, 6)
        check(code[:5].hex() == "4883fa4076" and site + 6 + code[5] == dest, "cutoff")
        found[hex(site)] = dict(max_small=64, branch=hex(dest))
    return dict(edges=found, names={hex(a): name for a, name in NAMES.items()}, allowed=[0, 1],
                external_slots={hex(k): hex(relative[k]) for k in SLOTS.values()})


def observe(tgt, image):
    def read(va, n):
        pos = image.offset(va)
        return image.data[pos:pos+n]
    result = edges(read, image.relative)
    fdes = {}
    for va, size in EXTENTS.items():
        check(tgt.fdes[va]["range"] == size and tgt.fdes[va]["fde"] == tgt.table[va], "extent")
        fdes[hex(va)] = dict(size=size, sha256=digest(tgt.body(va, size)))
    result.update(fdes=fdes, target=V["SHA"], compiler=V["RUSTC"])
    return result


def extract(release):
    files = sorted((release / "deps").glob("probe-*.probe.*.rcgu.o"))
    check(len(files) == 2, "codegen units")
    rows = {}
    for obj, idx, name in U["obj_functions"](files):
        if not name.endswith(("10first_wins", "4rows9last_wins")):
            continue
        key = "last" if name.endswith("4rows9last_wins") else "first"
        check(key not in rows and not obj.rel.get(idx), "duplicate or relocated helper")
        code = obj.section(idx)
        rows[key] = dict(symbol=name, size=len(code), body=code.hex(), sha256=digest(code),
                         frame=U["extract_frame"](obj, idx))
    check(set(rows) == {"first", "last"}, "control missing")
    return rows


def build():
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == V["RUSTC"], "compiler")
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe",
                        "--target-dir", out, "--", "-Csave-temps", "-Csymbol-mangling-version=v0"],
                       cwd=HERE / "harness", check=True)
        return extract(Path(out) / "release")


def verify(saved, tgt, image, rebuilt=None):
    rows = saved["compiled"]
    check(saved == dict(observe(tgt, image), compiled=rows), "observations")
    if rebuilt is not None:
        check(rows == rebuilt, "recompiled sections")
    check(set(rows) == {"last", "first"}, "missing control")
    for key, role, n in [("last", "4rows9last_wins", 312), ("first", "10first_wins", 226)]:
        row = rows[key]
        body = bytes.fromhex(row["body"])
        check(row["symbol"].endswith(role), "wrong helper")
        check(row["size"] == len(body) == n == row["frame"]["fde_range"], "helper extent")
        check(row["sha256"] == digest(body), "helper digest")
        check((body == tgt.body(HELPER, 312)) == (key == "last"), "raw comparison")
    frame = rows["last"]["frame"]
    actual = U["target_record"](tgt, HELPER)
    check(actual["aug"] == frame["aug"] == "zR" and frame["lsda"] is None and
          actual["cie"] == bytes.fromhex(frame["cie"]) and
          U["linked_program"](frame) == actual["program"], "unwind")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    verify(saved, *V["target"](), build() if args.rebuild else None)
    print(saved["compiler"], "ThinLTO", saved["target"])
    print("HeartbeatSnapshot, FDEs", len(saved["fdes"]), "external slots", saved["external_slots"])
    print("Option tags 0..1, two maps, distinct-key cutoff 64")
    print("0x2318720, last wins, 312/312 raw equal, zero relocation fields, CIE and CFA verified")
    print("First-wins control rejected at 226 bytes")
    print("Existing consensus helper. No window, parent identity or gate credit.")


if __name__ == "__main__":
    main()
