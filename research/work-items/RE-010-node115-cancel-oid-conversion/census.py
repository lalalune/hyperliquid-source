"""RE-010 #3924. Numeric cancellation conversion, unplaced rustc code only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
import x86_115

WINDOW_PREFIX = "node115-cancel-oid-conversion-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "-Clto=thin", "--crate-type=bin", "--crate-name=oid", "--emit=obj"]
# Offsets are the first bytes of the four-byte fields, not the opcodes.
OUTER = [
    (0x42, "handle_error", 0x64df498, 0x141e264),
    (0x5f, "_rjem_malloc", 0x64df480, 0x6355830),
    (0x83, "_rjem_mallocx", 0x64df590, 0x63577f0),
    (0xed, "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (0x133, "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (0x13b, "_Unwind_Resume", None, 0x63f0a50),
]
CENTRAL = [(offset, *row[1:]) for offset, row in zip(
    (0x42, 0x5f, 0x77, 0xda, 0x120, 0x128), OUTER, strict=True)]
# start, size, compiler profile, operands, exception table, incoming paths
COPIES = [
    (0x231c580, 300, ["-Cllvm-args=--machine-sink-load-instrs-threshold=8"], CENTRAL,
     [(64, 6, 265, 0), (70, 230, 0, 0)],
     [(0x2608d60, 0x9b, 0x2c2c470, 0x231d1c0), (0x2c0ede0, 0x464, 0x2c2c470, 0x231d1c0)]),
    (0x5b2fa90, 319, [], OUTER, [(64, 6, 284, 0), (70, 249, 0, 0)],
     [(0x5208530, 0xd0, 0x5568930, 0x5b320d0), (0x5208370, 0xd0, 0x55687e0, 0x5b31ea0)]),
]
check = unwind.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(deps, flags):
    lib, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["rustc", "+1.95.0", *FLAGS, *flags, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), str(HERE / "convert.rs")],
                       cwd=tmp, check=True)
        functions = {}
        for path in sorted(Path(tmp).glob("*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sec, off, size in obj.functions():
                for name in names:
                    if "7convert17h" not in name and "SpecFromIterNested" not in name:
                        continue
                    section = elf.get_section(sec)
                    check(off == 0 and size == section.data_size, "function extent")
                    rel = elf.get_section_by_name(".rela" + section.name)
                    check(rel["sh_info"] == sec, "relocation section")
                    syms = elf.get_section(rel["sh_link"])
                    fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                   addend=r["r_addend"], symbol=syms.get_symbol(r["r_info_sym"]).name)
                              for r in rel.iter_relocations()]
                    check(name not in functions, "duplicate rustc symbol")
                    functions[name] = section.data(), fields, obj.frame(sec, off)
        caller, = [n for n in functions if "7convert17h" in n]
        edge, = functions[caller][1]
        check(edge["kind"] == 4 and "SpecFromIterNested" in edge["symbol"], "mapping edge")
        return caller, edge, functions[edge["symbol"]]


def compare(copy, raw, fields, target):
    start, size, _, calls, _, _ = copy
    check(len(raw) == len(target) == size and len(fields) == len(calls), "extent or count")
    for r, (i, name, slot, dest) in zip(fields, calls):
        check((r["offset"], r["width"], r["kind"], r["addend"]) ==
              (i, 4, 9 if slot else 4, -4), "field")
        check(r["symbol"].endswith(name) and raw[i:i+4] == bytes(4), "symbol or bytes")
        op = b"\xff\x15" if slot else b"\xe8"
        check(raw[i-len(op):i] == op, "call opcode")
        check(start + i + 4 + struct.unpack_from("<i", target, i)[0] == (slot or dest), "redirect")
    stats = byte_progress.compare(raw, target, fields)
    check(stats["relocation_qualified"], "non-relocation difference")
    return stats


def evidence(image, copy, offset, caller, edge, rebuilt):
    start, size, flags, calls, sites, routes = copy
    raw, fields, frame = rebuilt
    target = image.body(start, size)
    want = image.frame(start)
    check(want["range"] == size and unwind.cause(frame, want) == "equal", "unwind")
    check(want["sites"] == sites, "landing pad")
    for key in ("cie", "cfa", "lsda"):
        bad = dict(want)
        bad[key] = bytes([want[key][0] ^ 1]) + want[key][1:]
        check(key in unwind.differences(frame, bad), "frame control")
    elf = ELFFile(io.BytesIO(image.data))
    dyn = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    for _, _, slot, dest in calls:
        if slot:
            r = dyn[slot]
            check((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, dest), "GOT")
            check(image.frame(dest)["range"] > 0, "callee FDE")
    plt = calls[-1][3]
    stub = elf.get_section_by_name(".plt")
    pos = plt - stub["sh_addr"]
    check(0 <= pos < stub.data_size-5 and stub.data()[pos:pos+6] ==
          b"\xff\x25" + struct.pack("<i", 0x64ee178-plt-6), "resume stub")
    table = elf.get_section_by_name(".rela.plt")
    jump, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178]
    check(jump["r_info_type"] == 7 and elf.get_section(table["sh_link"]).get_symbol(
        jump["r_info_sym"]).name == "_Unwind_Resume", "resume symbol")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for handler, entry, batch, collector in routes:
        for va, off, dst in [(handler, entry, batch), (batch, 0x73, start), (batch, 0x12b, collector)]:
            code = image.body(va, image.frame(va)["range"])
            ins = {a-va: (n, op, arg) for a, n, op, arg in decoder.disasm_lite(code, va)}
            check(ins[off] == (5, "call", hex(dst)), "caller")
            if va == batch:
                check(len(code) == 331 and ins[0x21][1:] == ("cmp", "r13, 0x2711")
                      and ins[0x28][1:] == ("jb", hex(batch+0x48)), "length guard")
    stats = compare(copy, raw, fields, target)
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            compare(copy, raw, fields, bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation at " + hex(i))
    return dict(start=start, end=start+size, source_offset=offset, profile=flags, source_body_sha256=sha(raw),
                target_body_sha256=sha(target), target_hex=target.hex(), caller=caller,
                mapper=edge, relocations=fields, bindings=calls, paths=routes,
                compiled_frame=frame, target_frame=want, comparison=stats)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="Vec numeric cancellation conversion",
            component="action-dispatch", dependency="rust-alloc", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, batch calls, rustc symbol and unwind",
            source_kind="Rust 1.95.0 alloc specialization", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    target = ROOT / "work/RE-010-node115-evm-handlers/target"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j", "4", "-p", "ad_val_ref"], cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    deps = target / "release/deps"
    payload, records = b"", []
    for copy in COPIES:
        first = build(deps, copy[2])
        check(first == build(deps, copy[2]), "repeat build")
        records.append(evidence(image, copy, len(payload), *first))
        payload += first[2][0]
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS,
               source_sha256=sha((HERE/"convert.rs").read_bytes()),
               lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()), records=records)
    for name, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", payload)]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    for row in records:
        start, end = row["start"], row["end"]
        for handler, off, batch, collector in row["paths"]:
            print(hex(handler+off), hex(batch), hex(start), "then", hex(collector))
        print("two identical builds", hex(start), hex(end), row["comparison"]["raw_equal_bytes"],
              "raw equal,", end-start-24, "equal outside six fields")
    print("619 mutations rejected, equal frames and LSDA, six metadata mutations rejected")


if __name__ == "__main__":
    main()
