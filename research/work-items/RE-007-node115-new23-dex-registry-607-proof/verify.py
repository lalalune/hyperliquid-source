# SPDX-License-Identifier: MIT
"""Run at repo root. Only the reconstructed Rust tests execute."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path("src/node115-dex-registry-l1map-keys")
NODE = Path("artifacts/node/115/hl-node")
BUILD = Path("work/t607").resolve()
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = "-C save-temps -C symbol-mangling-version=v0 -A warnings"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
ROLES = ("Iterator4next", "do_reserve_and_handle", "_rjem_malloc",
         "handle_error", "_rjem_sdallocx", "_Unwind_Resume")


def check(ok, why):
    if not ok:
        raise ValueError(why)


def build():
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    print("RUSTFLAGS=" + FLAGS)
    for action in ("build", "test"):
        cmd = ["cargo", "+1.95.0", action, "-j2", "--manifest-path", str(ROOT / "Cargo.toml"),
               "--release", "--locked", "--offline", "--example", "filtered", "-q"]
        print(*cmd)
        out = subprocess.check_output(cmd, text=True, env=dict(
            os.environ, CARGO_TARGET_DIR=str(BUILD), RUSTFLAGS=FLAGS))
        if action == "test":
            check("3 passed; 0 failed" in out, out)
            print(out.split("; finished in")[0].strip())


def objects():
    found = {}
    directory = BUILD / "release/examples"
    binary, = [p for p in directory.glob("filtered-????????????????")
               if p.samefile(directory / "filtered")]
    for path in sorted(directory.glob(binary.name + ".*.rcgu.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if "SpecFromIterNested" not in sym.name or "from_iter" not in sym.name:
                    continue
                if "nonzero_keys" in sym.name:
                    kind = "filtered"
                elif "Value176" in sym.name and "4keys0" in sym.name:
                    kind = "all"
                else:
                    continue
                i = sym["st_shndx"]
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                raw = elf.get_section(i).data()
                check(sym["st_value"] == 0 and len(raw) == sym["st_size"], "symbol extent")
                rel, = [r for r in elf.iter_sections()
                        if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
                table = elf.get_section(rel["sh_link"])
                rows = []
                for r in rel.iter_relocations():
                    name = table.get_symbol(r["r_info_sym"]).name
                    role, = [s for s in ROLES if s in name]
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], role, name))
                check(kind not in found, "ambiguous object, use a clean work/t607")
                found[kind] = raw, sorted(rows), sym.name
    for kind in ("all", "filtered"):
        raw, rows, name = found[kind]
        print(kind, name, len(raw), raw.hex())
        for row in rows:
            print("RELA", *row)
    return found


def decode(raw, va):
    ins = list(MD.disasm(raw, va))
    check(sum(x.size for x in ins) == len(raw), "decode")
    starts = {x.address for x in ins}
    for x in ins:
        if x.group(cs.CS_GRP_JUMP):
            check(x.operands[0].type == cs.CS_OP_IMM and x.operands[0].imm in starts, "CFG")
    return ins


def compare(obj, raw, va, peer=None, report=True):
    code, rows, _ = obj
    check(len(code) == len(raw), "size")
    mask = {i for off, *_ in rows for i in range(off, off + 4)}
    diffs = [i for i, (x, y) in enumerate(zip(code, raw)) if x != y]
    check(set(diffs) <= mask, "non-relocation mismatch")
    ins = decode(raw, va)
    calls = [x for x in ins if x.mnemonic == "call"]
    check(len(rows) == len(calls) == (8 if peer is None else 7), "call count")
    placement = {}
    if report:
        print(hex(va), hashlib.sha256(raw).hexdigest(), "raw_equal", len(raw)-len(diffs),
              "outside", len(raw)-len(mask), "diffs", *diffs)
    for (off, typ, add, role, _), call in zip(rows, calls):
        check(call.address + call.size == va + off + 4 and add == -4, "field")
        check(typ in (4, 9) and call.bytes[:-4] == (b'\xe8' if typ == 4 else b'\xff\x15'), "call type")
        dest = (call.operands[0].imm if typ == 4 else
                call.address + call.size + call.operands[0].mem.disp)
        check(placement.setdefault(role, (typ, dest)) == (typ, dest), "inconsistent helper")
        if peer is not None:
            expected_type, address = peer[role]
            check(typ == expected_type and struct.unpack_from("<i", raw, off)[0]
                  == address + add - (va + off), "peer displacement")
        if report:
            print(hex(call.address), "call", role, hex(dest))
    check(set(placement) == set(ROLES), "roles")
    if report and peer:
        for x in ins:
            if x.mnemonic == "cmp" and "[rdx +" in x.op_str:
                print(hex(x.address), x.mnemonic, x.op_str)
    return placement


def main():
    check(hashlib.sha256(NODE.read_bytes()).hexdigest() == DIGEST, "node")
    print("RE-007 #3920 node115", DIGEST, "capstone", cs.__version__)
    source = ROOT / "b/examples/filtered.rs"
    print(source, hashlib.sha256(source.read_bytes()).hexdigest())
    build()
    objs = objects()
    with NODE.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        base, data = text["sh_addr"], text.data()
        eh = elf.get_section_by_name(".eh_frame")
        frame = eh.data()
        got = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if t == 8}
    index = {}
    with open("work/index/node-115-fde.tsv") as f:
        next(f)
        for line in f:
            fields = line.split()
            index[int(fields[0], 16)] = int(fields[1], 16), int(fields[4], 16)

    def body(a):
        end, rec = index[a]
        delta, size = struct.unpack_from("<iI", frame, rec - eh["sh_addr"] + 8)
        check(rec + 8 + delta == a and size == end-a, "FDE")
        print("FDE", hex(rec), hex(a), hex(end), size)
        return data[a-base:end-base]

    for start, sibling, owners in [(0x22b2120, 0x22b2450, [0x2a84e60]),
                                   (0x5aca0f0, 0x5ac9df0, [0x5582180, 0x5585290])]:
        for owner in owners:
            calls = [(x.address, x.operands[0].imm) for x in MD.disasm(body(owner), owner)
                     if x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_IMM
                     and x.operands[0].imm in (start, sibling)]
            check([dst for _, dst in calls] == [start, sibling], "caller pair")
            for site, dst in calls:
                print(hex(site), "call", hex(dst))
        peer = compare(objs["all"], body(sibling), sibling)
        for role, (typ, addr) in peer.items():
            if typ == 9:
                print(role, "RELATIVE", hex(addr), hex(got[addr]))
            elif role != "_Unwind_Resume":
                print(role, hashlib.sha256(body(addr)).hexdigest())
        raw = body(start)
        compare(objs["filtered"], raw, start, peer)
        for offset, reason in [(raw.index(bytes.fromhex("48837a4800")) + 3, "non-relocation mismatch"),
                               (objs["filtered"][1][0][0], "peer displacement")]:
            corrupt = bytearray(raw)
            corrupt[offset] ^= 8
            try:
                compare(objs["filtered"], bytes(corrupt), start, peer, False)
            except ValueError as exc:
                check(str(exc) == reason, "wrong rejection")
                print("rejected", hex(start+offset), reason)
            else:
                raise ValueError("accepted corruption")


if __name__ == "__main__":
    main()
