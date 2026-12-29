import shutil
import hashlib
import io
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents
import byte_progress

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"

TARGETS = {
    "low_one": (0x5913430, 0x968, 1, {0x58e1f40: (0x58e247c, 0x58e28a9)}),
    "high_zero": (0x5913680, 0x14d8, 0, {0x58e36c0: (0x58e3c79, 0x58e40ba), 0x58ef750: (0x58f17e5,)}),
    "low_zero": (0x59138d0, 0x968, 0, {0x58e2a80: (0x58e3039, 0x58e347a), 0x58f1c20: (0x58f3cb5,)}),
    "high_one": (0x5913b20, 0x14d8, 1, {0x58e1400: (0x58e193c, 0x58e1d69)}),
}


def check(value, msg):
    if not value:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(options, units=2):

    # Compile temporary dependency copies with four local inlining choices.
    # No edits to the vendored source or object code.
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        crate = Path(tmp) / "trial"
        crate.mkdir()
        for name in ("lib.rs", "Cargo.lock"):
            shutil.copyfile(HERE / name, crate / name)
        manifest = (HERE / "Cargo.toml").read_text(encoding="utf-8")
        for name in ("indexmap-2.10.0", "hashbrown-0.15.4"):
            path = "../../../src/node115-risk-spot-hold-release/vendor/" + name
            folder = name.split("-")[0]
            shutil.copytree(HERE / path, crate / folder)
            manifest = manifest.replace(path, folder)
        (crate / "Cargo.toml").write_text(manifest, encoding="utf-8")

        def hint(path, signature, mode, previous=""):
            file = crate / path
            old = file.read_text(encoding="utf-8")
            pattern = previous + "    " + signature
            check(old.count(pattern) == 1, signature)
            file.write_text(old.replace(pattern, f"    #[inline({mode})]\n    " + signature), encoding="utf-8")

        hint("indexmap/src/map.rs", "pub fn entry(&mut self, key: K)", "always")
        hint("indexmap/src/map/core/entry.rs", "pub(crate) fn entry(&mut self, hash", "always")
        hint("indexmap/src/map.rs", "pub(crate) fn hash<Q:", "never")
        hint("hashbrown/src/raw/mod.rs", "pub fn find(&self, hash: u64, mut eq:", "never",
             "    #[inline]\n")
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "--offline", "--locked",
                        "--release", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
                        "-Crelocation-model=pie"], cwd=crate, check=True,
                       env=dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units),
                                RUSTFLAGS="-Cllvm-args=-inline-threshold=80 "+options))
        found = {}
        for path in Path(tmp).glob("release/deps/book_removals-*.book_removals.*rcgu.o"):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym.name not in TARGETS or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(sym["st_shndx"])
                check(sec.name == ".text." + sym.name and sym["st_value"] == 0
                      and sym["st_size"] == sec.data_size > 0, "symbol extent")
                rel = elf.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == sym["st_shndx"], "RELA section")
                rows = []
                for r in rel.iter_relocations():
                    s = symbols.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], width=4, addend=r["r_addend"],
                                     kind=r["r_info_type"], symbol=name))
                check(sym.name not in found, "duplicate")
                found[sym.name] = (sec.data(), rows)
        check(set(found) == set(TARGETS), "missing symbol")
        return found


CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DIRECT = (0x4ef4560, 0x4eff000, 0x582c250, 0x4dc85c0,
          0x4da8ba0, 0x4dc7110, 0x4da51e0, 0x51d4750)
ROLES = ("4hash", "4find", "10or_default", "5entry", "12remove_entry",
         "5entry", "10or_default", "6insert")


def decode(b, start):
    result = {i - start: (op, args) for i, _, op, args in CS.disasm_lite(b, start)}
    check(sum(n for _, n, _, _ in CS.disasm_lite(b, start)) == len(b), "partial decode")
    return result


def target(b, start, prefix, tag):
    check(len(b) == 583 + 3*tag, "extent")
    ins = decode(b, start)
    end = len(b) - 50

    def jump(off, op, dst):
        check(ins[off] == (op, hex(start+dst)), hex(off))

    check(ins[0x1f] == ("lea", f"rbx, [rdi + {prefix:#x}]") and
          ins[0xd8] == ("lea", f"rsi, [r15 + {prefix+0xd0:#x}]") and
          ins[0x1d2] == ("add", f"r15, {prefix+0x90:#x}"), "map offsets")
    check(ins[0xbe] == ("mov", "rcx, qword ptr [rax + 0x20]") and
          ins[0xdf] == ("mov", f"rax, qword ptr [r15 + {prefix+0x100:#x}]"), "counter offsets")
    for test, dec, store, next_, reg, addr in (
            (0xc2, 0xc7, 0xca, 0xce, "rcx", "rax + 0x20"),
            (0xe6, 0xeb, 0xee, 0xf5, "rax", f"r15 + {prefix+0x100:#x}")):
        check(ins[test] == ("test", f"{reg}, {reg}") and ins[dec] == ("dec", reg)
              and ins[store] == ("mov", f"qword ptr [{addr}], {reg}"), "guarded sub")
        jump(test+3, "je", next_)
    check(ins[0xce] == ("cmp", "r12, 0xa") and
          ins[0x112] == ("cmp", "dword ptr [rsp + 0x48], 1"), "code/entry")
    jump(0xd2, "jne", 0x1d2)
    jump(0x117, "jne", 0x1d2)
    check(ins[0x141] == ins[0x180] == ("test", "rdi, rdi") and
          ins[0x185] == ("dec", "rdi") and
          ins[0x1cf] == ("mov", "qword ptr [rax], rdi"), "occupied count")
    jump(0x144, "jne", 0x185)
    jump(0x146, "jmp", 0x199)
    jump(0x183, "je", 0x199)
    jump(0x188, "je", 0x199)
    for index, off in enumerate((0x148, 0x1a3)):
        check(ins[off] == ("cmp", "rax, qword ptr [rcx + 0x18]"), "bounds")
        panic = end+25*index
        jump(off+4, "jae", panic)
        for i, address in ((panic, 0x9171a2), (panic+7, 0x649cbf0+24*index),
                           (panic+19, 0x64df770)):
            size = 6 if i == panic+19 else 7
            check(ins[i][0] == ("call" if size == 6 else "lea") and
                  start+i+size+struct.unpack_from("<i", b, i+size-4)[0] == address, "panic RIP")
        check(ins[panic+14] == ("mov", "esi, 0x14"), "message length")
    check(ins[0x1f4 if tag else 0x1f7] == (("mov", "esi, 1") if tag else
                                            ("xor", "esi, esi")), "event")
    calls = [(i, a) for i, (op, a) in ins.items() if op == "call"]
    check(len(calls) == 10 and [int(a, 16) for _, a in calls[:8]] == list(DIRECT),
          "direct calls")
    return [(hex(i), a) for i, a in calls]


def compiled(b, rows, tag, panics, units=2):
    check(len(b) == (489 if panics == 1 else (583 if units == 1 else 581))+tag*3, "compiled extent")
    ins = decode(b, 0)
    check(len(rows) == 8+3*panics, "RELA count")
    for row, role, kind in zip(rows, ROLES+("rodata", "data.rel.ro", "expect_failed")*panics,
                               (4,)*8+(2, 2, 9)*panics, strict=True):
        i = row["offset"]
        check(row["kind"] == kind and row["addend"] == -4 and role in row["symbol"] and
              b[i:i+4] == bytes(4), "relocation")
        if kind != 2:
            check(ins[i-(1 if kind == 4 else 2)][0] == "call", "call field")
    check(sum(op == "call" for op, _ in ins.values()) == 8+panics, "calls")
    check(sum(op == "cmp" and a.endswith(" + 0x18]") for op, a in ins.values()) == panics,
          "bounds count")


def reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, KeyError):
        return
    raise AssertionError("control accepted")


def event_order(b, table):
    a = DIRECT[-1]
    ins = decode(b, a)
    base = a + 0x27 + struct.unpack_from("<i", b, 0x23)[0]
    check(base == 0x91dd80 and ins[0x20][0] == "lea", "jump table reference")
    destinations = [base + d for d in struct.unpack("<4i", table)]
    check(destinations == [0x51d47e1]*4, "tag targets")
    for off, expected in (
        (0xa, ("mov", "rbx, rdx")), (0xd, ("mov", "r14, rsi")),
        (0x6c, ("cmp", "r14, r11")), (0x79, ("cmp", "r14, 3")),
        (0x7d, ("ja", "0x51d48f0")), (0x83, ("mov", "r11, qword ptr [r10 + 8]")),
        (0x87, ("movsxd", "r15, dword ptr [rsi + r14*4]")),
        (0x8b, ("add", "r15, rsi")), (0x8e, ("jmp", "r15")),
        (0x91, ("cmp", "rbx, r11")), (0x94, ("seta", "r11b")),
        (0x98, ("sbb", "r11b, 0")), (0x1a0, ("mov", "al, 1")),
    ):
        check(ins[off] == expected, f"key order {off:#x}: {ins[off]}")
    return destinations


def main():
    data = (ROOT / NODE).read_bytes()
    check(sha(data) == SHA, "input")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    fdes = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}

    def read(name, a, n):
        s = elf.get_section_by_name(name)
        delta = a-s["sh_addr"]
        check(0 <= delta <= s["sh_size"]-n, "bounds")
        pos = s["sh_offset"]+delta
        return data[pos:pos+n]

    def body(a):
        return read(".text", a, fdes[a]["end"]-a)

    rels = {a: (kind, dst) for a, kind, dst in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data())
        if a in (0x649cbf0, 0x649cc08, 0x64df770)}
    check(rels == {0x649cbf0: (8, 0x4402cd), 0x649cc08: (8, 0x4402cd),
                   0x64df770: (8, 0x1680bd0)}, "RELATIVE")
    msg = read(".rodata", 0x9171a2, 20)
    path = read(".rodata", 0x4402cd, 24)
    check(msg == b"Out of bounds access" and path == b"base/src/l1_map/entry.rs", "panic")
    for a, line, col in [(0x649cbf0, 60, 13), (0x649cc08, 64, 17)]:
        check(struct.unpack("<QII", read(".data.rel.ro", a+8, 16)) == (24, line, col), "Location")
        print(hex(a), path, line, col, msg, "0x64df770 -> 0x1680bd0")
    check(all(a in fdes for a in (*DIRECT, 0x1680bd0)), "callee boundary")
    print("callee extents", [(hex(a), len(body(a))) for a in DIRECT])
    helper = body(DIRECT[-1])
    table = read(".rodata", 0x91dd80, 16)
    print("key order", sha(helper), table.hex(), [hex(a) for a in event_order(helper, table)])
    reject(event_order, helper, bytes(16))
    reject(event_order, helper[:0x7c]+bytes([2])+helper[0x7d:], table)
    print("2 helper controls")
    for key, (a, prefix, tag, callers) in TARGETS.items():
        ref = body(a)
        calls = target(ref, a, prefix, tag)
        check(fdes[a]["lsda"] is None, "LSDA")
        print(key, hex(a), hex(fdes[a]["end"]), "fde", hex(fdes[a]["fde"]), len(ref), sha(ref))
        print(calls)
        for caller, sites in callers.items():
            ins = decode(body(caller), caller)
            check([caller+i for i, op in ins.items() if op == ("call", hex(a))] == list(sites),
                  "caller")
            print(hex(caller), [hex(site) for site in sites])
        reject(target, ref[:-1], a, prefix, tag)
        reject(target, ref, a, prefix ^ 8, tag)
        reject(target, ref, a, prefix, tag ^ 1)
        for off in (0xd1, 0x116, 0x147, 0x14e, 0x189, 0x19d, 0x1a9, len(ref)-1):
            bad = bytearray(ref)
            bad[off] ^= 1
            reject(target, bytes(bad), a, prefix, tag)
        print("11 target controls")
    for panics, options in enumerate(("", "-Cllvm-args=-jump-threading-threshold=0"), 1):
        output = build(options)
        check(output == build(options), "repeat build")
        print("two identical builds", options or "baseline")
        for key, (a, _, tag, _) in TARGETS.items():
            raw, rows = output[key]
            compiled(raw, rows, tag, panics)
            reject(compiled, raw, rows[:-1], tag, panics)
            reject(compiled, raw, [dict(rows[0], kind=2), *rows[1:]], tag, panics)
            check(len(raw) != len(body(a)), "revisit extent mismatch")
            print(key, "unmatched", len(raw), "vs", len(body(a)), sha(raw), "2 object controls")
            print("RELA", [(hex(r["offset"]), r["kind"]) for r in rows])
    print("two-unit probes: 4 FDEs 2338 bytes, 0 aligned, 0 registered, 62 controls")
    # The single-unit object is the same length. Keep the full comparison
    # and diagnose the first offset where call placement stops agreeing.
    options = "-Cllvm-args=-jump-threading-threshold=0"
    output = build(options, 1)
    check(output == build(options, 1), "single unit unstable")
    print("one codegen unit, two identical builds", options)
    for key, (a, _, tag, _) in TARGETS.items():
        raw, rows = output[key]
        compiled(raw, rows, tag, 2, 1)
        ref = body(a)
        stats = byte_progress.compare(raw, ref, rows)
        check(len(stats["raw_difference_offsets"]) == 364 and
              len(stats["non_relocation_difference_offsets"]) == 314 and
              not stats["relocation_qualified"], "single-unit residual")
        reject(compiled, raw[:-1], rows, tag, 2, 1)
        reject(compiled, raw, rows[:-1], tag, 2, 1)
        print(key, hex(a), len(raw), sha(raw), "2 object controls")
        print("RELA", [(hex(r["offset"]), r["kind"]) for r in rows])
        print("equal", stats["raw_equal_bytes"], "of", len(raw),
              "outside RELA", stats["equal_non_relocation_bytes"], "of",
              stats["non_relocation_bytes"])
        print("difference bitmap, LSB first", bytes(
            sum((raw[i] != ref[i]) << (i % 8) for i in range(j, min(j+8, len(raw))))
            for j in range(0, len(raw), 8)).hex())
    print("4 aligned FDEs, 882 of 2338 equal, 0 qualified, 0 registered, 70 controls")


if __name__ == "__main__":
    main()
