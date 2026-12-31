"""Static checks of the #115 greeting map paths. No window registration."""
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
HELPER = 0x2318520
EXTENTS = {0x2CEAF00: 920, 0x2CE1DC0: 3186, 0x27392F0: 634, 0x2DAFD30: 297,
           0x2DD25F0: 453, 0x2E3C0F0: 482, HELPER: 499}
# Selected edges on the path from the greeting decoder to the two row readers,
# the normalizers and the shared duplicate handler. No masks or layout changes.
CALLS = {
    0x2CEAF98: 0x2CE1DC0, 0x2CE1E0C: 0x2CD79C0, 0x2CE1F2A: 0x27392F0,
    0x2739307: 0x2CD7CA0, 0x273935B: 0x232C5F0, 0x27393A7: 0x2DAFD30,
    0x27393D7: 0x2DD25F0, 0x2DD2609: 0x232BE90,
    0x2DAFD5E: HELPER, 0x2DD265A: HELPER,
    0x2DAFD9C: 0x23ABF60, 0x2DD269D: 0x23B6CC0,
    0x2DAFDCF: 0x24D0960, 0x2DD2702: 0x24D0960,
    0x2DAFE02: 0x26C75F0, 0x2DD275C: 0x26C75F0,
    0x2CE21DF: 0x232CFE0, 0x2CE2271: 0x232CFE0,
    0x2E3C108: 0x2CD7D90, 0x2E3C14C: 0x2CD7D90,
}
ROWS = {0x273934C: 0x24E80F0, 0x2DD25FD: 0x2455370,
        0x2CE21CD: 0x2E3C0F0, 0x2CE225F: 0x2E3C0F0}
LITERALS = {0x2CE1FBB: 0x60F7B7, 0x2CE1FCE: 0x456BB0}
SORT_SLOTS = {0x2DAFE14: 0x64E8640, 0x2DD276E: 0x64E8668}


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def edges(read, relative):
    found = {}
    for prefix, sites in [("e8", CALLS), ("488d15", ROWS), ("488d05", LITERALS), ("ff15", SORT_SLOTS)]:
        op = bytes.fromhex(prefix)
        for va, expected in sites.items():
            n = len(op) + 4
            instr = read(va, n)
            check(instr.startswith(op), "opcode")
            dest = va + n + struct.unpack("<i", instr[-4:])[0]
            check(dest == expected, "different edge")
            found[hex(va)] = hex(dest)
    for va, threshold, op, dest in [(0x2DAFD6E, 64, "4883fa", 0x2DAFDB0),
                                    (0x2DD266E, 64, "4883fa", 0x2DD26E3),
                                    (0x2DAFDEF, 21, "4883fe", 0x2DAFE0C),
                                    (0x2DD2749, 21, "4883fe", 0x2DD2766)]:
        instr = read(va, 6)
        check(instr[:3].hex() == op and instr[3] == threshold and
              instr[4] == (0x76 if threshold == 64 else 0x73) and
              va + 6 + instr[5] == dest, "threshold branch")
        found[hex(va)] = dict(compare=threshold, branch=hex(dest))
    check(read(0x60F7B7, 12) == b"GreetingHash" and
          struct.unpack("<QII", read(0x456BB0, 16)) == (0, 0, 2), "selector data")
    return dict(edges=found, name="GreetingHash", allowed=[0, 2],
                external_sort_slots={hex(k): hex(relative[k]) for k in SORT_SLOTS.values()})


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
        if "8dedup_by" not in name or "BlockSignature" not in name:
            continue
        key = "last" if "SignatureMap9from_wire" in name else "first"
        check(key not in rows and (key == "last" or "first_wins" in name), "helper identity")
        check(not obj.rel.get(idx), "unexpected relocation")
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
    for key, role, n in [("last", "SignatureMap9from_wire", 499), ("first", "first_wins", 268)]:
        row = rows[key]
        body = bytes.fromhex(row["body"])
        check(role in row["symbol"] and "8dedup_by" in row["symbol"], "wrong helper")
        check(row["size"] == len(body) == n == row["frame"]["fde_range"], "helper extent")
        check(row["sha256"] == digest(body), "helper digest")
        check((body == tgt.body(HELPER, 499)) == (key == "last"), "raw comparison")
    frame = rows["last"]["frame"]
    actual = U["target_record"](tgt, HELPER)
    check(actual["aug"] == frame["aug"] == "zR" and frame["lsda"] is None and
          actual["cie"] == bytes.fromhex(frame["cie"]) and
          U["linked_program"](frame) == actual["program"], "unwind")


def linked_result(path, expected):
    elf = U["Object"](path.read_bytes())
    sizes = {}
    for name, kind, idx, va, size in elf.syms:
        if kind != 2 or not idx:
            continue
        if "GreetingHashWith" in name and "6Decode6decode" in name:
            sizes["normalized" if "SignatureMap" in name else "wire"] = size
        if "8dedup_by" in name and size == len(expected):
            s = elf.sh[idx]
            offset = s[4] + va - s[3]
            check("dedup_by" not in sizes, "ambiguous dedup_by")
            body = elf.data[offset:offset+size]
            sizes["dedup_by"] = size
            differences = [i for i, (a, b) in enumerate(zip(body, expected)) if a != b]
            print("Linked dedup_by", digest(body), "raw equal", size - len(differences),
                  "first difference", differences[0] if differences else None)
    check(set(sizes) == {"wire", "normalized", "dedup_by"}, "linked fork comparison")
    return sizes


def check_crate(saved):
    # This additional check follows the live fork, unlike the frozen probe.
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == V["RUSTC"], "compiler")
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe",
                        "--target-dir", out, "--", "-Csave-temps", "-Csymbol-mangling-version=v0"],
                       cwd=HERE / "linked", check=True)
        return linked_result(Path(out) / "release/probe", bytes.fromhex(saved["compiled"]["last"]["body"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--crate", action="store_true", help="also compile the current fork")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    verify(saved, *V["target"](), build() if args.rebuild else None)
    print(saved["compiler"], "ThinLTO", saved["target"])
    print("GreetingHash, tags 0..2, verified FDEs", len(saved["fdes"]))
    print("Map readers and branches verified, external sort slots", saved["external_sort_slots"])
    print("0x2318520, last wins, 499/499 raw equal, zero relocation fields, CIE and CFA verified")
    print("First-wins control rejected at 268 bytes")
    if args.crate:
        print("Linked fork sizes", sorted(check_crate(saved).items()), "parent target", EXTENTS[0x2CE1DC0])
    print("Supporting alloc comparison only. No window, parent identity or gate credit.")


if __name__ == "__main__":
    main()
