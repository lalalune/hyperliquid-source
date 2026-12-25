"""RE-007. Predict release references from the disjoint rest function."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records
from elf_index import sections

BASE = HERE.parent / "RE-007-node115-rest-order"
BUILD = ROOT / "work/r45"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REST, RELEASE = 0x44875a0, 0x4487db0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def record(data, pos):
    size = struct.unpack_from("<I", data, pos)[0] + 4
    return data[pos:pos + size]


def compile_pair():
    command = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
               "--manifest-path", str((BASE / "harness/Cargo.toml").relative_to(ROOT)),
               "--target-dir", "work/r45", "-j2"]
    subprocess.run(command, cwd=ROOT, check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
    pairs = []
    for path in (BUILD / "release/deps").glob("resting-*.resting.*.rcgu.o"):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            found = {}
            for i, sec in enumerate(elf.iter_sections()):
                for start, name in [(REST, "4rest4rest17h"), (RELEASE, "4rest7release17h")]:
                    if sec.name.startswith(".text._ZN7resting" + name):
                        found[start] = (i, sec)
            if not found:
                continue
            check(len(found) == 2, "same CGU required for symbol indices")
            syms = elf.get_section_by_name(".symtab")
            eh = elf.get_section_by_name(".eh_frame").data()
            pair = {}
            for start, (i, sec) in found.items():
                fields = []
                for rel in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                    off, kind, idx, add = (rel[k] for k in
                        ("r_offset", "r_info_type", "r_info_sym", "r_addend"))
                    sym = syms.get_symbol(idx)
                    label = sym.name or elf.get_section(sym["st_shndx"]).name
                    check(kind in (2, 4, 9) and sec.data()[off:off+4] == bytes(4), "RELA form")
                    key = (idx, kind)
                    if label.startswith(".data.rel.ro."):
                        data = elf.get_section(sym["st_shndx"]).data()
                        if len(data) == 24:
                            _, length, line, col = struct.unpack("<QQII", data)
                            if length == 11:
                                check((line, col) == ((145, 16) if start == REST else (120, 27)),
                                      "oracle source location")
                                path_rel, = elf.get_section_by_name(".rela" + label).iter_relocations()
                                path_sym = syms.get_symbol(path_rel["r_info_sym"])
                                buf = elf.get_section(path_sym["st_shndx"]).data()
                                pos = path_sym["st_value"] + path_rel["r_addend"]
                                check(path_rel["r_info_type"] == 1 and path_rel["r_offset"] == 0
                                      and buf[pos:pos+length] == b"src/rest.rs", "Location path")
                                key = ("oracle bounds", kind)
                                label += f" rest.rs:{line}:{col}"
                    fields.append((off, key, add, label))
                bounds = [(off, label) for off, key, _, label in fields if key[0] == "oracle bounds"]
                check(len(bounds) == 1 and bounds[0][0]+6 == fields[-1][0] and
                      "panic_bounds_check" in fields[-1][-1], "oracle bounds call")
                frame, = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                          if syms.get_symbol(r["r_info_sym"])["st_shndx"] == i]
                check((frame["r_info_type"], frame["r_addend"]) == (2, 0), "FDE PC32")
                pos = frame["r_offset"] - 8
                fde = record(eh, pos)
                check(struct.unpack_from("<II", fde, 4) == (pos+4, 0), "source CIE and PC")
                pair[start] = sec.data(), fields, record(eh, 0), fde
                print(f"{start:#x} Rust {sec.data().hex()}")
                print(f"  .rela.eh_frame +{pos+8:#x} PC32 {sec.name} +0 FDE {fde.hex()}")
                for off, key, add, label in fields:
                    print(f"  +{off:#x} type={key[1]} add={add} {label}")
            pairs.append(pair)
    pair, = pairs
    check(b"".join(pair[x][0] for x in (REST, RELEASE)) ==
          bytes.fromhex((BASE / "source.hex").read_text()), "registered source drift")
    return pair


def decode(start, body):
    ins = {x.address: x for x in MD.disasm(body, start)}
    todo, seen, refs = [start], set(), {}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        x = ins[pc]
        after = pc + x.size
        if x.group(cs.CS_GRP_JUMP):
            check(x.operands[0].type == X86_OP_IMM, "branch form")
            todo.append(x.operands[0].imm)
        if x.mnemonic not in ("ret", "jmp") and after < start + len(body):
            todo.append(after)
        if x.mnemonic == "call" and x.operands[0].type == X86_OP_IMM:
            refs[pc+x.imm_offset-start] = (4, x.operands[0].imm, x)
        elif X86_REG_RIP in x.regs_access()[0]:
            refs[pc+x.disp_offset-start] = (9 if x.mnemonic == "call" else 2, after+x.disp, x)
        if start == RELEASE and (x.mnemonic == "call" or x.group(cs.CS_GRP_JUMP)):
            print(f"  {pc:#x} {x.bytes.hex()} {x.mnemonic} {x.op_str}")
    check(seen == set(ins) and sum(x.size for x in ins.values()) == len(body), "CFG extent")
    print(f"{start:#x} reachable instructions={len(seen)} refs={len(refs)}")
    return refs


def predictions(pair, peer, report=True):
    # Resolve S (or GOT slot) from peer instructions alone. PC points past disp32.
    symbols = {}
    for off, key, add, _ in pair[REST][1]:
        kind, dest, inst = peer[off]
        check(kind == key[1] and inst.address+inst.size == REST+off+4, "peer field")
        base = dest - 4 - add
        check(symbols.setdefault(key, base) == base, "inconsistent peer symbol")
    fields = {}
    for off, key, add, _ in pair[RELEASE][1]:
        disp = symbols[key] + add - (RELEASE+off)
        fields[off] = struct.pack("<i", disp)
        if report:
            print(f"  release +{off:#x} peer base={symbols[key]:#x} predicted={disp:+d}")
    return fields


def compare(code, fields, target):
    pos = 0
    for off, expected in sorted(fields.items()):
        check(pos <= off and code[pos:off] == target[pos:off], "ordinary bytes")
        check(expected == target[off:off+4], "placement")
        pos = off + 4
    check(code[pos:] == target[pos:], "tail")


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("host: x86_64-unknown-linux-gnu" in version, "host")
    print(version.strip(), "capstone", cs.__version__)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(image).hexdigest() == SHA, "node digest")
    print("node #115", SHA)
    secs = sections(image)
    frames = {f["start"]: f for f in eh_frame_records(image, secs)[1]}
    def read(addr, length):
        s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8 and
              s["address"] <= addr and addr+length <= s["address"]+s["size"]]
        pos = s["offset"] + addr - s["address"]
        return image[pos:pos+length]
    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    pair = compile_pair()
    targets = {}
    for start, caller, raw in [(REST, 0x23ee00b, 810), (RELEASE, 0x23d029c, 439)]:
        code, rels, cie, fde = pair[start]
        row = frames[start]
        check(row["end"] == start+len(code) and row["lsda"] is None, "target FDE")
        x = next(MD.disasm(read(caller, 6), caller))
        check(x.bytes[:2] == b"\xff\x15" and dyn[caller+6+x.disp] == start, "caller slot")
        print(f"{caller:#x} {x.bytes.hex()} call [{caller+6+x.disp:#x}] -> {start:#x}")
        actual = record(read(row["fde"], 128), 0)
        extra = len(fde)-len(actual)
        header = struct.pack("<IIi", len(fde)-extra-4, row["fde"]+4-row["cie"],
                             start-row["fde"]-8)
        check(actual[:12] == header, "linked FDE header")
        check(read(row["cie"], len(cie)) == cie and extra in (0, 4) and
              fde[12:] == actual[12:] + bytes(extra), "CFI payload")
        print(f"  FDE {row['fde']:#x} {actual.hex()} CIE equal={len(cie)} extra source nops={extra}")
        targets[start] = read(start, len(code))
        count = sum(a == b for a,b in zip(code, targets[start], strict=True))
        check(count == raw, "raw count")
        print(f"  raw {count}/{len(code)}")
    peer = decode(REST, targets[REST])
    check(len(peer) == len(pair[REST][1]) == 15, "peer count")
    pos = 0
    for off in sorted(peer):
        check(pair[REST][0][pos:off] == targets[REST][pos:off], "peer ordinary bytes")
        pos = off + 4
    check(pair[REST][0][pos:] == targets[REST][pos:], "peer tail")
    for off, (kind, dest, inst) in sorted(peer.items()):
        print(f"  {inst.address:#x} {inst.mnemonic} {inst.op_str} -> {dest:#x}")
        if kind in (4, 9):
            helper = dest if kind == 4 else dyn[dest]
            print(f"    helper FDE {helper:#x}..{frames[helper]['end']:#x}")
    loc = peer[0x357][1]
    check(struct.unpack("<QII", read(loc+8,16)) == (37,433,18) and
          read(dyn[loc],37) == b"l1/src/clearinghouse/oracle/oracle.rs", "oracle Location")
    print(f"oracle Location {loc:#x} -> {dyn[loc]:#x} oracle.rs:433:18")
    fields = predictions(pair, peer)
    code, rels = pair[RELEASE][:2]
    target = targets[RELEASE]
    compare(code, fields, target)
    refs = decode(RELEASE, target)
    check(len(fields) == 14 and set(fields) == set(refs), "release inventory")
    for off, key, _, _ in rels:
        check(refs[off][0] == key[1], "reference type")
    # A different valid helper FDE substituted in the peer should spoil the prediction.
    wrong = peer.copy()
    kind, _, inst = peer[0x295]
    wrong[0x295] = kind, peer[0x21a][1], inst
    try:
        compare(code, predictions(pair, wrong, False), target)
    except ValueError as err:
        check(str(err) == "placement", "peer control reason")
    else:
        raise ValueError("accepted wrong peer helper")
    print("rejected peer Index::apply replaced by default_leverage FDE")
    for off in [0, *fields]:
        corrupt = bytearray(target)
        corrupt[off] ^= 1
        try:
            compare(code, fields, corrupt)
        except ValueError as err:
            check(str(err) == ("placement" if off else "ordinary bytes"), "control reason")
        else:
            raise ValueError("accepted corrupt input")
    print("PASS release 434 ordinary + 56 predicted = 490/490; rejected opcode and 14 corrupt fields")


if __name__ == "__main__":
    main()
