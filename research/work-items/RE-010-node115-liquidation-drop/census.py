"""RE-010 #3924. Liquidation cleanup, unplaced rustc code only."""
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

WINDOW_PREFIX = "node115-liquidation-drop-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "-Clto=thin", "--crate-type=bin", "--crate-name=liquidate", "--emit=obj"]
# Cleanup function, BTreeMap destination and caller paths.
# Each path gives the caller, the protected start, its call destination,
# the landing pad, the stack displacement and the ordinary tree drop.
COPIES = [
    (0x25fa400, 0x2474d20, [(0x262aa00, 0x3e5, 0x2c300a0, 0x10da, 0x160, 0x6e3)]),
    (0x51c5e50, 0x5246190, [(0x523e710, 0x1cd, 0x5571e70, 0xfcd, 0xb0, 0x468),
                            (0x523d6b0, 0x1cd, 0x5570660, 0xfcd, 0xb0, 0x468)]),
]
TREE = "btree..map..BTreeMap"
DROP = "drop_in_place$LT$liquidate..State$GT$"
check = unwind.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(deps, reverse=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        src = HERE / "drop.rs"
        if reverse:
            old = "    pub rows: Map,\n    pub keys: Vec<Key>,"
            alt = src.read_text(encoding="utf-8").replace(old, "    pub keys: Vec<Key>,\n    pub rows: Map,")
            check(alt != src.read_text(encoding="utf-8"), "negative fixture")
            src = Path(tmp) / "reverse.rs"
            src.write_text(alt, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), str(src)],
                       cwd=tmp, check=True)
        functions = {}
        for path in Path(tmp).glob("*.rcgu.o"):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sec, off, size in obj.functions():
                for name in names:
                    if DROP not in name and TREE not in name:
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
        name, = [n for n in functions if DROP in n]
        body, fields, frame = functions[name]
        if reverse:
            return len(body)
        edge = fields[0]["symbol"]
        check(TREE in edge and "Drop$GT$4drop" in edge, "tree binding")
        return name, body, fields, frame, functions[edge]


def compare(start, raw, fields, target, calls):
    size = 130
    check(len(raw) == len(target) == size and len(fields) == len(calls), "extent or count")
    for r, (i, name, slot, dest) in zip(fields, calls):
        check((r["offset"], r["width"], r["kind"], r["addend"]) ==
              (i, 4, 9 if slot else 4, -4), "field")
        check(name in r["symbol"] and raw[i:i+4] == bytes(4), "symbol or bytes")
        op = (b"\xff\x25" if i == 0x4f else b"\xff\x15") if slot else b"\xe8"
        check(raw[i-len(op):i] == op, "call opcode")
        check(start + i + 4 + struct.unpack_from("<i", target, i)[0] == (slot or dest), "redirect")
    stats = byte_progress.compare(raw, target, fields)
    check(stats["relocation_qualified"], "non-relocation difference")
    return stats


def verify_path(image, decoder, route, start, tree):
    va, at, dest, pad, disp, normal = route
    frame = image.frame(va)
    code = image.body(va, frame["range"])
    ins = {a-va: (op, arg) for a, n, op, arg in decoder.disasm_lite(code, va)}
    check((at, 0x29, pad, 0) in frame["sites"], "protected range")
    check(ins[at] == ("lea", f"rax, [rsp + {disp:#x}]")
          and ins[at+8] == ("mov", "qword ptr [rsp], rax")
          and ins[at+0x24] == ("call", hex(dest)), "argument")
    check(ins[pad] == ("mov", "rbx, rax")
          and ins[pad+3] == ("lea", f"rdi, [rsp + {disp:#x}]")
          and ins[pad+11] == ("call", hex(start)), "unwind call")
    check((pad+3, 13, frame["range"]-8, 1) in frame["sites"], "nested cleanup")
    check(ins[normal-24] == ("mov", f"rsi, qword ptr [rsp + {disp+24:#x}]")
          and ins[normal-8] == ("lea", f"rdi, [rsp + {disp+32:#x}]")
          and ins[normal] == ("call", hex(tree)), "ordinary drop")
    return dict(handler=va, protected=at, callee=dest, pad=pad, argument=disp,
                call=pad+11, ordinary=normal, protected_hex=code[at:at+41].hex(),
                landing_hex=code[pad:pad+16].hex(), ordinary_hex=code[normal-24:normal+5].hex())


def same_frame(frame, want):
    return (frame["cfa"] == want["cfa"] + bytes(4)
            and unwind.differences(frame, want) == ["cfa"]
            and unwind.cause(frame, want) == "padding")


def evidence(image, copy, rebuilt):
    start, tree, routes = copy
    size = 130
    calls = [(0x18, TREE, None, tree),
             *((i, "_rjem_sdallocx", 0x64df4a0, 0x635de30) for i in (0x2c, 0x4f, 0x76)),
             (0x7e, "_Unwind_Resume", None, 0x63f0a50)]
    sites = [(23, 5, 91, 0), (28, 102, 0, 0)]
    name, raw, fields, frame, (helper, rel, aux) = rebuilt
    target = image.body(start, size)
    want = image.frame(start)
    check(want["range"] == size and same_frame(frame, want), "unwind")
    check(want["sites"] == sites, "landing pad")
    for key in ("cie", "cfa", "lsda"):
        bad = dict(want)
        bad[key] = bytes([want[key][0] ^ 1]) + want[key][1:]
        check(not same_frame(frame, bad), "frame control")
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
    paths = [verify_path(image, decoder, r, start, tree) for r in routes]
    stats = compare(start, raw, fields, target, calls)
    for truncated in (target[:-1], target + bytes(1)):
        try:
            compare(start, raw, fields, truncated, calls)
        except ValueError:
            continue
        raise ValueError("accepted wrong extent")
    # Keep the local tree mismatch separate from the already registered tree.
    actual = image.body(tree, 845)
    check(image.frame(tree)["range"] == len(helper) == 845, "tree FDE")
    stored = HERE.parent / "RE-002-node115-hashbrown-residual-navigation-link/linked-code.bin"
    pos = {0x2474d20: 14917, 0x5246190: 22221}[tree]
    check(actual == stored.read_bytes()[pos:pos+845], "registered tree")
    diff = byte_progress.compare(helper, actual, rel)
    masked = {j for f in rel for j in range(f["offset"], f["offset"]+4)}
    mismatch = [j for j in range(845) if helper[j] != actual[j] and j not in masked]
    check(len(mismatch) == 14 and set(mismatch) <=
          set(range(0x43, 0x4b)) | set(range(0x1f4, 0x1fc)), "tree differences")
    residual = dict(tree=tree, source_hex=helper.hex(), target_hex=actual.hex(),
                    comparison=diff, relocations=rel, outside_fields=mismatch,
                    unwind=unwind.cause(aux, image.frame(tree)))
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            compare(start, raw, fields, bad, calls)
        except ValueError:
            continue
        raise ValueError("accepted mutation at " + hex(i))
    return dict(start=start, end=start+size, source_offset=0, source_body_sha256=sha(raw),
                target_body_sha256=sha(target), target_hex=target.hex(), symbol=name,
                tree_trial=residual, relocations=fields, bindings=calls, paths=paths,
                compiled_frame=frame, target_frame=want, comparison=stats)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="Liquidation argument drop glue (layout witness)",
            component="action-dispatch", dependency="rust-core", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, LSDA and cleanup calls, rustc symbol and unwind",
            source_kind="Rust 1.95.0 core::ptr::drop_in_place", evidence=census,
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
    first = build(deps)
    check(first == build(deps), "repeat build")
    check(build(deps, reverse=True) == 78, "field order control")
    payload = first[1]
    records = [evidence(image, copy, first) for copy in COPIES]
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS,
               source_sha256=sha((HERE/"drop.rs").read_bytes()),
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
        for path in row["paths"]:
            print(hex(path["handler"]+path["call"]), "->", hex(start))
        print("two identical builds", hex(start), hex(end), row["comparison"]["raw_equal_bytes"],
              "raw equal, 110 equal outside five fields, tree residual 14")
    print("260 mutations and four wrong extents rejected, four extra CFA nops and equal LSDA, six metadata mutations rejected")
    print("reversing declaration order produced 78 bytes")


if __name__ == "__main__":
    main()
