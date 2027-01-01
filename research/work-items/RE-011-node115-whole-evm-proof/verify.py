"""Offline #115 RETURN/REVERT dispatch and closure proof. Run from checkout root."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Consumer FDE, source LEA, RETURN, REVERT, shared exit helper
ROWS = [(0x4345480, 0x434571c, 0x4335960, 0x4335ad0, 0x43354c0),
        (0x433e7a0, 0x433edfc, 0x4335960, 0x4335ad0, 0x43354c0),
        (0x4f00f10, 0x4f00fe2, 0x546c1b0, 0x546c310, 0x546bd10)]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def reject(fn, reason):
    try:
        fn()
    except ValueError as e:
        if str(e) != reason:
            raise
        print("rejected:", reason)
        return
    raise ValueError("accepted corruption")


def build(cold=True):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        obj = Path(tmp) / "dispatch.o"
        source = HERE / "dispatch.rs"
        if not cold:
            plain = Path(tmp) / "plain.rs"
            plain.write_text(source.read_text().replace("core::hint::cold_path();", ""))
            source = plain
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "-O", "--emit=obj",
                        "-C", "relocation-model=static", source, "-o", obj], check=True)
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
    result = {}
    for name in ("op_return", "op_revert"):
        code = elf.get_section_by_name(".text." + name).data()
        rel = elf.get_section_by_name(".rela.text." + name)
        fix, = rel.iter_relocations()
        sym = elf.get_section(rel["sh_link"]).get_symbol(fix["r_info_sym"])
        check((sym.name, sym["st_shndx"], fix["r_info_type"], fix["r_addend"]) ==
              ("finish", "SHN_UNDEF", 4, -4), "unexpected PLT32 binding")
        result[name] = code, fix["r_offset"], fix["r_addend"]
    return result


def rip(i):
    check("rip" in i.op_str, "expected PC-relative reference")
    return i.address + i.size + i.disp


def table(consumer, site, ret, rev, helper):
    ins = decode(consumer)
    pos = next(n for n, i in enumerate(ins) if i.address == site)
    src, dst, count, call = ins[pos:pos+4]
    check(src.mnemonic == dst.mnemonic == "lea" and src.op_str.startswith("rsi, ") and
          dst.op_str.startswith("rdi, [rsp + ") and count.mnemonic == "mov" and
          count.op_str == "edx, 0x800" and call.mnemonic == "call", "table copy CFG")
    info, _ = rel[rip(call)]
    check(info & 0xffffffff == 6 and elf.get_section_by_name(".dynsym").get_symbol(
          info >> 32).name == "memcpy", "copy import")
    base = rip(src)
    entries = []
    for opcode in range(256):
        kind, ptr = rel[base + 8 * opcode]
        check(kind == 8 and ptr in ends, "non-FDE or non-relative slot")
        entries.append(ptr)
    check((entries[0xf3], entries[0xfd]) == (ret, rev), "wrong opcode binding")
    for op, label in [(1, "arithmetic3add"), (0x56, "control4jump"), (0x58, "control2pc")]:
        check(label in windows[entries[op]]["label"], "opcode anchor")
    print(f"copy {site:#x} table={base:#x} 256 slots f3={ret:#x} fd={rev:#x}")
    return set(entries)


def compare(code, start, helper, obj):
    raw, off, addend = obj
    linked = bytearray(raw)
    struct.pack_into("<i", linked, off, helper + addend - (start + off))
    check(code == linked, "linked FDE mismatch")
    ins = decode(start)
    tail, = [i for i in ins if i.mnemonic == "jmp"]
    check(tail.address + tail.imm_offset == start + off and
          tail.operands[0].imm == helper, "tail target")
    if len(code) == 29:
        check(ins[1].mnemonic == "jb" and ins[1].operands[0].imm == ins[-2].address
              and ins[-1].mnemonic == "ret", "cold edge")
    print(f"{start:#x} size={len(code)} PLT32+{off} -> {helper:#x} raw_diff="
          f"{[i for i, (a,b) in enumerate(zip(raw, code)) if a != b]} linked_diff=[] "
          f"sha256={hashlib.sha256(code).hexdigest()}")


def closure(start, vector, cleanup):
    check(ends[start] - start == 1058 and ends[cleanup] - cleanup == 132, "helper extent")
    ins = decode(start)
    sites = {i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith("j"):
            check(i.operands[0].imm in sites, "branch outside helper CFG")
    refs = [rip(i) for i in ins if i.mnemonic == "lea" and "rip" in i.op_str]
    check(refs[0] == vector and any(i.mnemonic == "call" and i.op_str == hex(cleanup)
                                   for i in ins), "helper dependencies")
    check(any(i.mnemonic == "mov" and i.op_str == "ebp, edx" for i in ins) and
          sum(i.op_str == "byte ptr [r14 + 0x110], bpl" for i in ins) == 2, "kind stores")
    for a, line, col, suffix in zip(refs[1:], [142, 228, 228], [28, 25, 45],
                                   [b"interpreter_types.rs", b"interpreter/shared_memory.rs",
                                    b"interpreter/shared_memory.rs"], strict=True):
        kind, path = rel[a]
        length, l, c = struct.unpack("<QII", read(a+8, 16))
        check((kind, l, c) == (8, line, col) and
              read(path, length).endswith(b"/revm-interpreter/src/" + suffix), "Location")
    slots = [rel[vector + i*8] for i in range(5)]
    check(all(k == 8 and x in ends for k, x in slots), "callback slots")
    check([x for _, x in slots[1:3]] == [0x161be20, 0x161bd80], "shared callbacks")
    check([i.mnemonic for i in decode(slots[3][1])] == ["xor", "ret"] and
          [i.mnemonic for i in decode(slots[4][1])] == ["ret"], "short callbacks")
    ctor = decode(slots[0][1])
    check(any(i.mnemonic == "lea" and rip(i) == vector for i in ctor), "callback backref")
    print(f"helper={start:#x} cleanup={cleanup:#x} Locations={list(map(hex,refs[1:]))} "
          f"vector={vector:#x} callbacks={[hex(x) for _,x in slots]}")
    cleanup_body = decode(cleanup)
    for n, i in enumerate(cleanup_body):
        if i.mnemonic == "lock dec":
            skip, arg, slow = cleanup_body[n+1:n+4]
            check(skip.mnemonic == "jne" and skip.operands[0].imm == slow.address + slow.size
                  and arg.op_str == "rdi, [rbx + 0x48]" and slow.mnemonic == "call"
                  and rip(slow) == 0x64e4fa8, "last reference edge")
    check(sum(i.mnemonic == "lock dec" for i in cleanup_body) == 2, "cleanup arms")
    bindings = {rip(i): rel[rip(i)] for i in ins + cleanup_body if "rip" in i.op_str
                and i.mnemonic != "lea"}
    check(all(k == 8 or a == 0x64df508 for a, (k, _) in bindings.items()), "GOT entry")
    print("GOT", [(hex(a), hex(v) if k == 8 else "memcpy") for a, (k, v) in sorted(bindings.items())])
    return ins, cleanup_body, ctor


def peer(left, right):
    # Target-to-target diagnostic only. Compare all non-address bytes.
    differences = []
    for a, b in zip(left, right, strict=True):
        if a.bytes == b.bytes:
            continue
        x, y = bytearray(a.bytes), bytearray(b.bytes)
        if "rip" in a.op_str:
            off, size = a.disp_offset, a.disp_size
            p, q = rip(a), rip(b)
        else:
            check(a.mnemonic == b.mnemonic == "call", "unexpected peer delta")
            off, size = a.imm_offset, a.imm_size
            p, q = a.operands[0].imm, b.operands[0].imm
        check(size == 4, "field width")
        x[off:off+4] = y[off:off+4] = bytes(4)
        check(x == y, "non-address peer difference")
        if p != q:
            differences.append(f"{p:#x}/{q:#x}")
    print(f"peer {left[0].address:#x}/{right[0].address:#x} distinct references={differences}")


data = Path("artifacts/node/115/hl-node").read_bytes()
check(hashlib.sha256(data).hexdigest() == SHA, "artifact digest")
print("node115", SHA)
elf = ELFFile(io.BytesIO(data))
ends = {r["start"]: r["end"] for r in fde_extents(data)[1] if r["section"] == ".text"}
rel = {a: (k, p) for a, k, p in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}


def read(a, size):
    off = next(elf.address_offsets(a, size))
    return data[off:off+size]


def decode(a):
    ins = list(md.disasm(read(a, ends[a]-a), a))
    check(ins[-1].address + ins[-1].size == ends[a], "partial decode")
    return ins


with open("research/catalogue/byte-coverage.json") as f:
    windows = {w["start"]: w for w in json.load(f, object_pairs_hook=_strict_object_pairs_263_2304)["windows"] if w["target"] == "node115"}
with (HERE.parent / "RE-011-node115-evm-mapped-inventory/inventory.tsv").open() as f:
    mapped = {int(r["start"], 16): r["ownership_status"] for r in csv.DictReader(f, delimiter="\t")}
targets = set().union(*(table(*row) for row in ROWS))
groups = Counter()
for a in targets:
    w = windows.get(a)
    if w:
        check(w["end"] == ends[a] and w["relocation_qualified"] and
              hashlib.sha256(read(a, ends[a]-a)).hexdigest() == w["target_body_sha256"], "window")
    groups[(mapped.get(a, "outside"), w["component"] if w else "open")] += 1
print("dispatch distinct", len(targets), sorted(groups.items()))
print("evm windows by dependency", Counter(w.get("dependency") or "component" for w in windows.values()
                                           if w["component"] == "evm"))
print("dispatch FDE bytes by catalogue owner",
      {owner: sum(ends[a]-a for a in targets if windows.get(a, {}).get("component", "open") == owner)
       for owner in ("evm", "foundation", "open")})
plain = build(False)["op_revert"]
print("without cold hint: PLT32 offset", plain[1])
reject(lambda: compare(read(0x4335ad0, 29), 0x4335ad0, 0x43354c0, plain), "linked FDE mismatch")
obj = build()
for _, _, ret, rev, helper in ROWS[::2]:
    for a, name in [(ret, "op_return"), (rev, "op_revert")]:
        body = read(a, ends[a]-a)
        compare(body, a, helper, obj[name])
        bad = bytearray(body)
        bad[obj[name][1]] ^= 1
        reject(lambda: compare(bad, a, helper, obj[name]), "linked FDE mismatch")
left = closure(0x43354c0, 0x6485430, 0x4354780)
right = closure(0x546bd10, 0x64a98c0, 0x5621f40)
for pair in zip(left, right):
    peer(*pair)
# Follow the common zero-count release through its own unwind range.
kind, drop = rel[0x64e4fa8]
check((kind, drop, ends[drop]-drop) == (8, 0x5bde820, 273), "drop binding")
slow = decode(drop)
check(sum(i.mnemonic == "lock dec" and i.op_str == "qword ptr [rbx + 8]" for i in slow) == 2
      and sum(i.op_str == "eax, dword ptr [rbx + 0x78]" for i in slow) == 2, "drop layout")
check([rip(i) for i in slow if i.mnemonic == "lea" and "rip" in i.op_str] ==
      [0x941d5f, 0x64bf0b0] * 2, "Once diagnostic refs")
kind, path = rel[0x64bf0b0]
length, line, col = struct.unpack("<QII", read(0x64bf0b8, 16))
check((kind, line, col) == (8, 91, 18) and b"invalid Once state" in read(0x941d5f, 60)
      and read(path, length).endswith(b"/sys/sync/once/futex.rs"), "Once diagnostic")
print("cleanup +0x48 -> 0x64e4fa8 ->", hex(drop), read(path, length).decode(), line, col)
rel[0x6486690] = rel[0x6486690 + 10*8]
reject(lambda: table(*ROWS[0]), "wrong opcode binding")
