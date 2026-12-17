"""Static RE-002 replay. Run from repository root with the pinned offline cache."""
from hashlib import sha256
from pathlib import Path
import json
import os
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = 0x28286E0
DROP = 0x24716C0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def packet(name):
    return HERE.parent / ("RE-002-" + name)


node = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(node) == SHA, "wrong target")
print("node", SHA)
vendor = json.loads((packet("node115-vendor-inventory") / "inventory.json").read_text())
facts = json.loads((packet("build-provenance") / "provenance-115.json").read_text())["facts"]
check(vendor["target"]["sha256"] == SHA and vendor["rustc"].encode() in node, "vendor stamp")
check(any(f["key"] == "rustc.commit_path" and f["value"] == COMMIT for f in facts), "pin")
version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
check(COMMIT in version and "host: x86_64-unknown-linux-gnu" in version, "rustc")
print(version.strip())
print("capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def code(addr, length):
    # .text and .plt file bias for this digest
    return node[addr - 4096:addr - 4096 + length]


def frame(at, start, size, lsda):
    # Shared zPLR CIE, pcrel sdata4 initial location and LSDA.
    _, delta, pc, length, aug, ptr = struct.unpack_from("<IIiIBi", node, at)
    cie = at + 4 - delta
    check(cie == 0x103D604 and node[cie+8:cie+14] == b"\x01zPLR\0"
          and node[cie+23:cie+25] == b"\x1b\x1b", "CIE")
    check((at+8+pc, length, aug, at+17+ptr) == (start, size, 4, lsda), "FDE")
    print("fde", hex(at), hex(start), size, "lsda", hex(lsda))


frame(0x114EC90, BASE, 192, 0x23DE58)
frame(0x1110288, DROP, 730, 0x21D744)
for at, start, size, lsda, site in [
    (0x10A5F90, 0x1C59DE0, 80, 0x1BFCB8, 0x1C59DE7),
    (0x10AD054, 0x1D34940, 2616, 0x1C5F40, 0x1D35187),
]:
    frame(at, start, size, lsda)
    ins = next(i for i in md.disasm(code(start, size), start) if i.address == site)
    check(ins.mnemonic == "call" and ins.operands[0].type == cs.CS_OP_IMM
          and ins.operands[0].imm == BASE, "caller")
    print(hex(site), ins.mnemonic, ins.op_str)

target = code(BASE, 192)
old = packet("i3929-harness-same-extent-wave2")
row, = [w for w in json.loads((old / "census.json").read_text())["records"]
        if w["start"] == BASE]
offset = row["source_offset"]
previous = (old / "bodies.bin").read_bytes()[offset:offset+192]
check(digest(previous) == row["source_body_sha256"]
      and digest(target) == row["target_body_sha256"], "prior bodies")

build = Path("work/iter-proof")
subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", str(HERE / "Cargo.toml"),
                "--offline", "--locked", "--release", "-j2", "--target-dir", str(build)],
               env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
obj, = (build / "release/deps").glob("imap-*.imap.*.rcgu.o")
elf = ELFFile(obj.open("rb"))
raw = elf.get_section_by_name(".text.release").data()
helper, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "Payload" in s.name]
check((len(raw), helper.data_size) == (192, 730), "extents")
for section, addr in [(".text.release", 0x23DE58), (helper.name, 0x21D744)]:
    table = elf.get_section_by_name(".gcc_except_table" + section[5:]).data()
    check(table == node[addr:addr+len(table)] and len(table) in (28, 16), "LSDA")
    print("LSDA bytes", table.hex())

# Validate target endpoints independently of the caller displacements.
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", node[0x6be8:0x16a8b0]) if t == 8}
for slot, dest in [(0x64DF4A0, 0x635DE30), (0x64DF4C0, 0x1680CAB), (0x64DF830, 0x1680C10)]:
    check(relative[slot] == dest, "relative slot")
    print("RELATIVE", hex(slot), hex(dest))
plt = 0x63F0A50
check(code(plt, 2) == b"\xff\x25" and
      plt+6+struct.unpack("<i", code(plt+2, 4))[0] == 0x64EE178, "PLT")
exe = ELFFile(Path("artifacts/node/115/hl-node").open("rb"))
jump, = [r for r in exe.get_section_by_name(".rela.plt").iter_relocations()
         if r["r_offset"] == 0x64EE178]
check(jump["r_info_type"] == 7 and exe.get_section_by_name(".dynsym").get_symbol(
    jump["r_info_sym"]).name == "_Unwind_Resume", "unwind import")


def fields(section, expected, start, body):
    rel = elf.get_section_by_name(".rela" + section)
    symtab = elf.get_section(rel["sh_link"])
    mask = set()
    for r in rel.iter_relocations():
        pos = r["r_offset"]
        kind, token, endpoint = expected[pos]
        symbol = symtab.get_symbol(r["r_info_sym"])
        name = symbol.name or elf.get_section(symbol["st_shndx"]).name
        check(r["r_info_type"] == kind and r["r_addend"] == -4 and token in name, "symbol")
        check(start + pos + 4 + struct.unpack_from("<i", body, pos)[0] == endpoint, "edge")
        check(pos not in mask, "duplicate")
        mask.update(range(pos, pos+4))
        print(hex(start), "+", pos, "type", kind, token.split("17h")[0], hex(endpoint))
    check(len(mask) == 4*len(expected), "missing fields")
    return mask


def differences(a, b, mask):
    check(len(a) == len(b), "length")
    return [i for i in range(len(a)) if i not in mask and a[i] != b[i]]


alloc = (9, "_rjem_sdallocx", 0x64DF4A0)
drop = (4, helper.name, DROP)
edges = {62: drop, 104: alloc, 141: drop, 174: alloc, 182: (4, "_Unwind_Resume", plt),
         188: (9, "panic_in_cleanup", 0x64DF4C0)}
# Use a stable name in output even if Cargo changes the symbol hash.
mask = fields(".text.release", edges, BASE, target)
check(differences(previous, target, mask) == [44], "prior mismatch")
print("prior +44", hex(previous[44]), "rebuilt", hex(raw[44]), "target", hex(target[44]))
print("release raw", raw.hex())
print("release target", digest(target), "raw unequal", differences(raw, target, set()))


def qualify(candidate):
    check(not differences(candidate, target, mask), "non-relocation mismatch")
    check(all(candidate[i] == 0 for i in mask), "unexpected RELA placeholder")


qualify(raw)
bad = bytearray(raw)
bad[44] = previous[44]
try:
    qualify(bad)
except ValueError as err:
    print("rejected prior field offset:", err)
else:
    raise ValueError("accepted corrupt offset")

instructions = list(md.disasm(target, BASE))
check(sum(i.size for i in instructions) == 192, "decode")
branches = [(i.address-BASE, i.operands[0].imm-BASE) for i in instructions
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
check(branches == [(52, 71), (69, 48), (78, 108), (131, 150), (148, 128), (157, 178)],
      "loop and capacity branches")
print("release branches", branches, "168/168 outside RELA")

peer = code(DROP, 730)
peer_mask = fields(helper.name, {51: alloc, 586: alloc, 669: alloc, 709: alloc,
                                716: (2, ".data.rel.ro.", 0x642FBA8),
                                722: (9, "unwrap_failed", 0x64DF830)}, DROP, peer)
path = f"/rustc/{COMMIT}/library/alloc/src/collections/btree/navigate.rs".encode()
loc = 0x642FBA8
check(node[relative[loc]:relative[loc]+len(path)] == path and
      struct.unpack_from("<QII", node, loc-8192+8) == (len(path), 600, 48), "location")
diff = differences(helper.data(), peer, peer_mask)
print("helper outside RELA differences", diff)
for start, end in [(67, 75), (246, 251), (428, 436)]:
    chunks = [data[start:end] for data in (helper.data(), peer)]
    pair = [[(i.mnemonic, i.op_str) for i in md.disasm(chunk, 0)] for chunk in chunks]
    check(len(pair[0]) == 2 and pair[0] == pair[1][::-1], "instruction order")
    print(start, "source then target", *(chunk.hex() for chunk in chunks), pair[0])
check(len(diff) == 18 and all(67 <= i < 75 or 246 <= i < 251 or 428 <= i < 436
                              for i in diff), "helper residual")
print("PASS release only")
