"""Offline RE-002 #3929 replay. Run from repository root with Python 3."""
import csv
import hashlib
import io
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

packet = Path(__file__).parent
build = Path("work/iana-target")
node = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #3929 node115", digest)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
subprocess.run(["cargo", "+1.95.0", "rustc", "-j2", "--frozen", "--release",
                "--manifest-path", packet / "Cargo.toml", "--target-dir", build,
                "--", "-Csave-temps"], check=True)

elf = ELFFile(io.BytesIO(node))
text = elf.get_section_by_name(".text")
assert text["sh_addr"] - text["sh_offset"] == 4096
assert elf.get_section_by_name(".data.rel.ro")["sh_addr"] - elf.get_section_by_name(".data.rel.ro")["sh_offset"] == 8192
relas = {a: (info, val) for a, info, val in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data())}


def relative(slot):
    info, val = relas[slot]
    assert info == 8
    return val


chrono, inner, config, words, drop = 0x162aff0, 0x2e9ba00, 0x2e9af00, 0x2e9abf0, 0x2e9b520
names = {inner: "get_timezone_inner", config: "etc_config_system",
         words: "IterWords", drop: "drop_in_place$LT$std..io..buffered..bufreader..BufReader"}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        va = int(row["start_va"], 16)
        if va not in names and va != chrono:
            continue
        # #115 .eh_frame at file offset == VA, signed PC-relative start.
        frame = int(row["fde_va"], 16)
        delta, size = struct.unpack_from("<iI", node, frame + 8)
        assert frame + 8 + delta == va and va + size == int(row["end_va"], 16)
        body = bodies[va] = node[va-4096:va-4096+size]
        decoded = list(decoder.disasm(body, va))
        assert sum(i.size for i in decoded) == size
        ins.update({i.address: i for i in decoded})
        for i in decoded:
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                assert i.operands[0].imm in ins and va <= i.operands[0].imm < va + size
        print(f"FDE {frame:#x} {va:#x}+{size} {len(decoded)} insns", hashlib.sha256(body).hexdigest())


def rip(addr):
    i = ins[addr]
    assert any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands)
    return addr + i.size + i.disp


assert ins[0x162b065].mnemonic == "call" and relative(rip(0x162b065)) == inner
assert ins[0x162b076].op_str == "0x162b144"
base = relative(rip(0x162b15a))
assert node[base:base+19] == b"/usr/share/zoneinfo"
for a in (0x162b05d, 0x162b065, 0x162b06b, 0x162b073, 0x162b076):
    print(hex(a), ins[a].mnemonic, ins[a].op_str)
print("chrono slot", hex(rip(0x162b065)), "success path base", hex(base))
assert relative(rip(0x2e9b054)) == words
calls = [hex(a) for a, i in ins.items() if config <= a < drop and i.mnemonic == "call" and i.op_str == "r14"]
assert len(calls) == 8
print("IterWords slot", hex(rip(0x2e9b054)), "call r14 sites", *calls)

objects = {}
for file in sorted((build / "release/deps").glob("iana_replay-*iana_time_zone*.o")):
    obj = ELFFile(io.BytesIO(file.read_bytes()))
    for sec in obj.iter_sections():
        for va, tag in names.items():
            if sec.name.startswith(".text.") and tag in sec.name:
                assert va not in objects, "stale CGUs, use a fresh work/iana-target"
                objects[va] = obj, sec


def compare(va, target):
    obj, sec = objects[va]
    code = sec.data()
    assert len(code) == len(target)
    fields = {}
    masked = set()
    for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
        off = r["r_offset"]
        assert r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        dest = va + off + 4 + struct.unpack_from("<i", target, off)[0]
        fields[off] = (name, dest, r["r_info_type"])
        masked.update(range(off, off+4))
    diff = [i for i, (x, y) in enumerate(zip(code, target)) if x != y]
    assert set(diff) <= masked, "non-relocation mismatch"
    if va == drop:
        assert fields == {20: ("_rjem_sdallocx", 0x64df4a0, 9), 30: ("close", 0x64dfe78, 9)}, "wrong GOT edge"
    print(hex(va), "equal outside RELA", len(code)-len(masked), "raw diffs", *diff)
    print("offset:dest", *(f"{k:x}:{d:x}" for k, (_, d, _) in fields.items()))
    return fields


refs = {v: compare(v, bodies[v]) for v in names}
assert refs[inner][0x234][1] == config and "etc_config_system" in refs[inner][0x234][0]
assert "IterWords" in refs[config][0x157][0] and relative(refs[config][0x157][1]) == words
for off in (0x5a9, 0x612):
    name, dest, kind = refs[config][off]
    assert name == objects[drop][1].name and dest == drop and kind == 4
    assert ins[config+off-1].mnemonic == "call" and ins[config+off+7].op_str == "0x63f0a50"
assert relative(0x64df4a0) == 0x635de30
info, add = relas[0x64dfe78]
assert info & 0xffffffff == 6 and add == 0
assert elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "close"
assert ins[drop+11].op_str == hex(drop+24)
# Link only the rebuilt cleanup using dynamic slots independent of its operands.
dyn = elf.get_section_by_name(".dynsym")
sdslot, = [a for a, pair in relas.items() if pair == (8, 0x635de30)]
clslot, = [a for a, (typ, val) in relas.items()
           if typ & 0xffffffff == 6 and dyn.get_symbol(typ >> 32).name == "close"]
slots = {"_rjem_sdallocx": sdslot, "close": clslot}
linked = bytearray(objects[drop][1].data())
print("object", linked.hex())
for off, (sym, _, _) in refs[drop].items():
    struct.pack_into("<i", linked, off, slots[sym] - 4 - (drop + off))
assert linked == bodies[drop]
print("placed cleanup 34/34", hashlib.sha256(linked).hexdigest())
print(objects[drop][1].name)
print("drop edges 0x64df4a0 -> 0x635de30 and 0x64dfe78 -> close")
for a in sorted(ins):
    if drop <= a < drop+34:
        print(hex(a), ins[a].mnemonic, ins[a].op_str)

path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/iana-time-zone/src/tz_linux.rs"
assert node.index(path) == 0x449081 and node.count(path) == 1
for va, off in [(words, 0x2e2), (words, 0x2eb), (inner, 0x1be), (inner, 0x2bb)]:
    name, loc, kind = refs[va][off]
    data = objects[va][0].get_section_by_name(name).data()
    assert kind == 2 and len(data) == 24
    assert relative(loc) == 0x449081 and struct.unpack_from("<Q", node, loc-8192+8)[0] == len(path)
    assert data[16:] == node[loc-8192+16:loc-8192+24]
    print(hex(loc), "tz_linux.rs line,column", *struct.unpack("<II", data[16:]))

for off, reason in [(11, "non-relocation mismatch"), (20, "wrong GOT edge")]:
    bad = bytearray(bodies[drop])
    bad[off] ^= 1
    try:
        compare(drop, bad)
    except AssertionError as err:
        assert str(err) == reason
        print("rejected flipped bit at", hex(drop+off), reason)
    else:
        raise AssertionError("accepted corruption")
