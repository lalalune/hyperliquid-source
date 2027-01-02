"""RE-002 #3914: rebuild the reth-chainspec fork ChainSpec::blob_params_at_timestamp at 0x4309bf0 and compare it to node #115.

  verify.py            rebuild the probe three times, compare, and require the committed records and body
  verify.py --write    rebuild and rewrite records.json and bodies.bin

Static only. The node #115 ELF is parsed as data. The probe is compiled offline from the
committed harness and its lockfile, and it is never executed.
"""
import argparse
import glob
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

UNWIND = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-unwind-wave1/verify.py"))
MAPPED = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-mapped-inventory/verify.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
START, SIZE = 0x4309BF0, 915
HOST = "ChainSpec$GT$24blob_params_at_timestamp"
PRIMARY, REPEAT, SECOND = 4, 16, 1
BODIES, RECORDS = HERE / "bodies.bin", HERE / "records.json"
check = bp.require

MEMCMP_SLOT = 0x64DFB50
NAMES = {0x45A5C0: b"Osaka", 0x45A5BA: b"Prague", 0x45A5B4: b"Cancun"}


def build(units, out):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe", "--target-dir", out,
           "--config", f"profile.release.codegen-units={units}", "--", "-Csave-temps"]
    subprocess.run(cmd, cwd=HERE / "harness", check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env=dict(__import__("os").environ, CARGO_INCREMENTAL="0"))
    files = [Path(p) for p in sorted(glob.glob(f"{out}/release/deps/probe-*.probe.*-cgu.*.rcgu.o"))]
    check(1 <= len(files) <= units, "probe codegen units")
    return UNWIND["obj_functions"](files)


def symbol(obj, sym):
    name, stype, shndx, _, _ = obj.syms[sym]
    return obj.section_name(shndx) if stype == 3 else name


def host(functions):
    rows = [f for f in functions if HOST in f[2]]
    check(len(rows) == 1, "one probe host function")
    (obj, idx, name), = rows
    rel = [dict(offset=o, kind=k, addend=a, symbol=symbol(obj, s)) for o, k, a, s in obj.rel[idx]]
    return obj, idx, name, obj.section(idx), rel


def glob_dat(data):
    elf = ELFFile(io.BytesIO(data))
    rela, dynsym = elf.get_section_by_name(".rela.dyn"), elf.get_section_by_name(".dynsym")
    out = {}
    for r in rela.iter_relocations():
        if r["r_info_type"] != 6:
            continue
        if r["r_offset"] in out:
            raise ValueError("duplicate GLOB_DAT slot %#x" % r["r_offset"])
        out[r["r_offset"]] = dynsym.get_symbol(r["r_info_sym"]).name
    return out


def probe_bytes(obj, sym, addend, n):
    _, stype, shndx, value, _ = obj.syms[sym]
    off = (0 if stype == 3 else value) + addend + 4
    return obj.section(shndx)[off:off + n]


def bindings(image, data, code, obj, idx, rel):
    gd = glob_dat(data)
    rows, names = [], []
    for (off, kind, add, sym), r in zip(obj.rel[idx], rel):
        dest = START + off + 4 + struct.unpack_from("<i", code, off)[0]
        row = dict(offset=off, kind=kind, symbol=r["symbol"], destination=hex(dest))
        if "memcmp" in r["symbol"]:
            check(kind == 9 and add == -4 and dest == MEMCMP_SLOT, f"memcmp slot at +{off}")
            check(code[off - 2:off] == bytes([0xFF, 0x15]) and image.within(dest, ".got"), "GOT call")
            check(gd.get(dest) == "memcmp", "memcmp GLOB_DAT import")
            row["slot_value"] = "memcmp"
        else:
            check(kind == 2 and dest in NAMES, f"data reference at +{off}")
            want = NAMES[dest]
            theirs = image.data[image.offset(dest):image.offset(dest) + len(want)]
            mine = probe_bytes(obj, sym, add, len(want))
            check(theirs == want and mine == want, f"hardfork name bytes at +{off}")
            row["meaning"] = "hardfork name " + want.decode()
            names.append(want.decode())
        rows.append(row)
    check(names == ["Osaka", "Prague", "Cancun"], "lookup order Osaka, Prague, Cancun")
    check(sum(1 for r in rows if "slot_value" in r) == 3, "three memcmp calls")
    return rows


def run():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(len(data) == 105896032 and bp.digest(data) == SHA, "node #115")
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUSTC, "compiler")
    tgt, image = UNWIND["Target"](data), MAPPED["_load_ownership"]().Image(data)
    check(tgt.fdes[START]["range"] == SIZE, "#115 FDE extent")
    check(tgt.table[START] == tgt.fdes[START]["fde"], "#115 unwind header entry")
    target = tgt.body(START, SIZE)
    with tempfile.TemporaryDirectory() as out:
        obj, idx, name, source, rel = host(build(PRIMARY, f"{out}/a"))
        comparison = bp.compare(source, target, rel)
        check(comparison["relocation_qualified"], "non-relocation difference")
        check(all(source[r["offset"]:r["offset"] + 4] == bytes(4) for r in rel), "unplaced fields")
        edges = bindings(image, data, target, obj, idx, rel)
        repeats = {}
        for units in (REPEAT, SECOND):
            repeats[units] = host(build(units, f"{out}/u{units}"))[3] == source
        check(all(repeats.values()), "rebuild at another unit count differs")
    mutations = {}
    flipped = bytearray(source)
    flipped[0x100] ^= 1
    mutations["bit flip at +256"] = bp.compare(bytes(flipped), target, rel)["relocation_qualified"]
    mutations["target shifted one byte"] = bp.compare(source, tgt.body(START + 1, SIZE), rel)["relocation_qualified"]
    mutations["first relocation field unmasked"] = bp.compare(source, target, rel[1:])["relocation_qualified"]
    check(not any(mutations.values()), "mutation control matched")
    record = dict(
        target_sha256=SHA, compiler=RUSTC, start=START, end=START + SIZE, function=name,
        codegen_units=PRIMARY, source_offset=0, bytes=SIZE, source_body_sha256=bp.digest(source),
        target_body_sha256=bp.digest(target), relocations=rel, bindings=edges, comparison=comparison,
        repeats={str(k): v for k, v in repeats.items()}, mutations=mutations,
    )
    return dict(records=[record]), source


def report(doc):
    r = doc["records"][0]
    c = r["comparison"]
    print(f"Linux x86-64 node #115 {SHA}")
    print(r["compiler"])
    print(f"{r['start']:x}..{r['end']:x} {r['function']} cgu={r['codegen_units']}")
    print(f"bytes {c['bytes']} raw-equal {c['raw_equal_bytes']} relocation fields {len(r['relocations'])} "
          f"qualified {c['relocation_qualified']} source {r['source_body_sha256']} target {r['target_body_sha256']}")
    for b in r["bindings"]:
        print(f"  +{b['offset']} kind {b['kind']} {b['destination']} {b.get('slot_value', b.get('meaning'))}")
    for k, v in r["repeats"].items():
        print(f"rebuild cgu={k} identical {v}")
    for k, v in r["mutations"].items():
        print(f"mutation {k}: qualified {v}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    doc, body = run()
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text)
        BODIES.write_bytes(body)
    else:
        check(RECORDS.read_text() == text, "records.json differs from the rebuild")
        check(BODIES.read_bytes() == body, "bodies.bin differs from the rebuild")
    report(doc)


if __name__ == "__main__":
    main()
