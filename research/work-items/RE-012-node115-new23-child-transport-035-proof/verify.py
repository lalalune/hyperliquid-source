"""Static Linux node #115 HeaderCaseMap binding. MIT."""
import csv
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

import capstone as cs
from elftools.elf.elffile import ELFFile
import json

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
caller, writer, insert, table, method, drop = (
    0x2e7a850, 0x2e77070, 0x2e88100, 0x2e957a0, 0x2e86c00, 0x2e87750)
names = {caller: "Client", writer: "write_headers_original_case",
         insert: "Extensions6insert", table: "HashMap", method: "Any::type_id",
         drop: "HeaderCaseMap"}


def check(value, reason):
    if not value:
        raise ValueError(reason)


path = Path("artifacts/node/115/hl-node")
blob = bytearray(path.read_bytes())
check(sha256(blob).hexdigest() == digest, "artifact")
print("node115", digest, "capstone", cs.__version__)
with path.open("rb") as stream:
    elf = ELFFile(stream)
    check(elf["e_machine"] == "EM_X86_64", "arch")
    sections = {s.name: s.header for s in elf.iter_sections()}


def offset(addr, size, name):
    h = sections[name]
    delta = addr - h.sh_addr
    check(0 <= delta <= h.sh_size - size, name)
    return h.sh_offset + delta


def read(addr, size, name=".rodata"):
    pos = offset(addr, size, name)
    return bytes(blob[pos:pos+size])


with open("work/index/node-115-fde.tsv") as f:
    idx = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
           if int(r["start_va"], 16) in names}
with open("research/catalogue/byte-coverage.json") as f:
    rows = {r["start"]: r for r in json.load(f)["windows"]
            if r["target"] == "node115" and r["start"] in names}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, label in names.items():
    row = rows[start]
    fde = int(idx[start]["fde_va"], 16)
    _, back, delta, size = unpack_from("<IIiI", read(fde, 16, ".eh_frame"))
    cie = fde + 4 - back
    c = read(cie, 26, ".eh_frame")
    check((c[8:12] == b"\x01zR\0" and c[16] == 27) or
          (c[8:14] == b"\x01zPLR\0" and c[24] == 27), "pcrel sdata4")
    check(fde + 8 + delta == start and start + size == row["end"] ==
          int(idx[start]["end_va"], 16), "extent")
    body = read(start, size, ".text")
    check(label in row["label"] and sha256(body).hexdigest() ==
          row["target_body_sha256"], "ownership")
    decoded = list(md.disasm(body, start))
    check(sum(i.size for i in decoded) == size, "decode")
    ins.update((i.address, i) for i in decoded)
    print(row["id"], f"fde={fde:x} size={size} raw_diff={size-row['raw_equal_bytes']}",
          "nonrel_diff", len(row["non_relocation_difference_offsets"]))

# Follow one vacant first-lane insert and the first matching lane on read.
# Calls fall through on normal return. Record every instruction on these slices.
def trace(start, stop, taken=()):
    pc = start
    seen = set()
    while pc != stop:
        check(pc not in seen and pc in ins, "path")
        seen.add(pc)
        i = ins[pc]
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        check(i.mnemonic != "ret", "early return")
        pc = (i.operands[0].imm if i.mnemonic == "jmp" or pc in taken
              else pc + i.size)
    check(set(taken) <= seen, "missing edge")


trace(insert, 0x2e881b8, (0x2e88117,))
trace(0x2e881c1, 0x2e881dd)
trace(table, 0x2e95931, (0x2e9581f, 0x2e95897))
trace(0x2e7b06c, 0x2e7b9cf, (0x2e7b0f4, 0x2e7b143))
trace(method, method + 13)
check(ins[method + 13].mnemonic == "ret", "return")
print("fallback", ins[0x2e7b149].op_str)
rel = sections[".rela.dyn"]
records = iter_unpack("<QQq", read(rel.sh_addr, rel.sh_size, ".rela.dyn"))
slots = {va: (rel.sh_offset + 24*n, kind, target)
         for n, (va, kind, target) in enumerate(records)
         if 0x645b920 <= va < 0x645b940}


def rip(pc):
    i = ins[pc]
    mem, = [op.mem for op in i.operands if op.type == cs.CS_OP_MEM]
    check(mem.base == cs.x86.X86_REG_RIP, "rip")
    return pc + i.size + mem.disp


def decode(pc):
    return next(md.disasm(read(pc, ins[pc].size, ".text"), pc))


def displacement(pc, index):
    op = decode(pc).operands[index]
    check(op.type == cs.CS_OP_MEM, "memory operand")
    return op.mem.disp


def prove():
    check(ins[0x2e957dc].operands[1].imm == 57, "tag shift")
    check(ins[0x2e9590a].operands[1].imm == ins[0x2e7b0d9].operands[1].imm == 5,
          "bucket scale")
    key_off, payload, vtable = (displacement(pc, 0) for pc in
                                (0x2e95920, 0x2e95927, 0x2e9592b))
    check((key_off, key_off+8, payload, vtable) ==
          tuple(displacement(pc, 1) for pc in
                (0x2e7b0ea, 0x2e7b0e3, 0x2e7b11f, 0x2e7b123)),
          "bucket pairing")
    check(ins[0x2e7b11f].op_str.startswith("rbx,") and
          ins[0x2e7b12c].op_str == ins[0x2e7b9c7].op_str == "rsi, rbx",
          "payload forwarding")
    check(displacement(0x2e881cd, 0) == displacement(0x2e7b12f, 0) == 24,
          "method index")
    vt = rip(0x2e881a3)
    check(set(slots) == {vt, vt+24}, "slots")
    for va, expected in ((vt, drop), (vt+24, method)):
        pos = slots[va][0]
        check(unpack_from("<QQq", blob, pos) == (va, 8, expected), "relative slot")
    check(read(vt+8, 16, ".data.rel.ro") == (96).to_bytes(8, "little") +
          (8).to_bytes(8, "little"), "layout")
    data = rip(0x2e88196)
    check(data == rip(method+3) == rip(0x2e881d5), "shared key address")
    key = read(data, 16)
    fields = []
    for pc in (0x2e7b0a9, 0x2e7b091):
        i = decode(pc)
        check(i.imm_size == 8, "key width")
        fields.extend(range(pc+i.imm_offset-caller, pc+i.size-caller))
    check(sorted(fields) == rows[caller]["non_relocation_difference_offsets"],
          "residual offsets")
    check(key == b"".join(decode(pc).bytes[-8:] for pc in
                          (0x2e7b0a9, 0x2e7b091)), "caller key")
    check(read(rip(0x2e7b09d), 16) == bytes([key[-1] >> 1])*16, "tag")
    check(ins[0x2e7b12f].op_str == "qword ptr [rax + 0x18]", "dispatch")
    branch = decode(0x2e7b143)
    check(branch.mnemonic == "je" and branch.operands[0].imm == 0x2e7b9bb,
          "downcast edge")
    check(ins[0x2e881b3].operands[0].imm == table and
          ins[0x2e7b9ca].operands[0].imm == writer, "direct calls")
    return f"key@{data:x}={key.hex()} tag={key[-1] >> 1:02x} vt={vt:x}"


print(prove())
for va, (pos, kind, target) in slots.items():
    print(f"rela {va:x} type={kind} addend={target:x}", blob[pos:pos+24].hex())
for pos, reason in [(offset(0x2e9592a, 1, ".text"), "bucket pairing"),
                    (slots[0x645b938][0]+16, "relative slot"),
                    (offset(rip(0x2e88196), 16, ".rodata"), "caller key"),
                    (offset(rip(0x2e7b09d), 16, ".rodata"), "tag"),
                    (offset(0x2e7b144, 1, ".text"), "downcast edge")]:
    blob[pos] ^= 1
    try:
        prove()
    except ValueError as exc:
        check(str(exc) == reason, "unexpected control")
        print(f"rejected file+{pos:x} xor 01", reason)
    else:
        raise ValueError("accepted corruption")
    finally:
        blob[pos] ^= 1
prove()
