# SPDX-License-Identifier: MIT
"""Static RE-012 #3927 constructor comparison. No linked image is produced."""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

BASE = 0x25034F0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
root, build = map(Path, sys.argv[1:])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def candidate(folder):
    hits = []
    for obj in folder.glob("*.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if "ProfiledRwLock" not in sym.name or "3new17h" not in sym.name or not sym["st_size"]:
                    continue
                s = elf.get_section(sym["st_shndx"])
                check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                      and sym["st_size"] == s.data_size, "symbol extent")
                rela = elf.get_section_by_name(".rela" + s.name)
                check(rela["sh_info"] == sym["st_shndx"], "wrong relocation section")
                rows = []
                for r in rela.iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    check(r["r_addend"] == -4, "addend")
                    rows.append((r["r_offset"], r["r_info_type"], name))
                hits.append((s.data(), sorted(rows)))
    [hit] = hits
    return hit


def fields(body, rows):
    allowed = {}
    end = 0
    for ins in md.disasm(body, 0):
        end = ins.address + ins.size
        if ins.bytes[0] == 0xe8 and ins.size == 5:
            allowed[end - 4] = 4
        elif ins.disp_size == 4 and any(op.type == cs.x86.X86_OP_MEM and
                op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands):
            allowed[ins.address + ins.disp_offset] = {"lea": 2, "call": 9, "mov": 9}[ins.mnemonic]
    check(end == len(body) and len(rows) == len(allowed) == 29
          and [(i, k) for i, k, _ in rows] == sorted(allowed.items()), "operand coverage")
    return {i + j for i, _, _ in rows for j in range(4)}


def equal(body, mask):
    return len(body) == len(target) and all(body[i] == b for i, b in enumerate(target) if i not in mask)


def audit(rows, image, verbose=False):
    forward, reverse = {}, {}
    for index, (i, kind, name) in enumerate(rows):
        address = BASE + i + 4 + struct.unpack_from("<i", image, i)[0]
        dest = slots[address] if kind == 9 else address
        label = re.sub(r"17h[0-9a-f]{16}E(\.llvm\.\d+)?$", "E", name)
        label = re.sub(r"^anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+$", r"anon.\1", label)
        if index == 24:
            check(label == "_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slowE"
                  and address == 0x64e5f88 and dest == 0x2ee4040, "Arc edge")
        else:
            site = sibling[index]
            check(label == site["symbol"].split("#")[0] and dest == int(site["destination"], 16),
                  f"site {index} {label} {dest:x}")
        check(forward.setdefault(name, dest) == dest and reverse.setdefault(dest, name) == name, "alias")
        if verbose:
            print(f"field +{i:04x} type={kind} addend=-4 ref={address:x} dest={dest:x} {name}")


with (root / "artifacts/node/115/hl-node").open("rb") as f:
    check(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "digest")
    elf = ELFFile(f)
    eh = elf.get_section_by_name(".eh_frame")
    pos = 0x111cf20
    f.seek(pos)
    fde = f.read(84)
    length, back, delta, size = struct.unpack_from("<IIiI", fde)
    f.seek(pos + 4 - back)
    cie = f.read(32)
    check(cie[8:14] == b"\x01zPLR\0" and cie[24] == 0x1b and length == 80
          and eh["sh_addr"] + pos - eh["sh_offset"] + 8 + delta == BASE and size == 1347, "FDE")
    f.seek(next(elf.address_offsets(BASE, size)))
    target = f.read(size)
    f.seek(next(elf.address_offsets(0x2ee4040, 473)))
    check(digest(f.read(473)) == "cd093195af41888b7963999942961febdb0afcb47d495b51dbe2a67e2c6061f6", "slow")
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    check((0x64df508, (7 << 32) | 6, 0) in struct.iter_unpack("<QQq", dyn.data())
          and elf.get_section(dyn["sh_link"]).get_symbol(7).name == "memcpy", "memcpy import")
    slots[0x64df508] = 0x64df508

wave = root / "research/work-items/RE-012-i3927-node-runtime-dec24-wave19/records.json"
doc = json.loads(wave.read_text(encoding="utf-8"))
check(doc["target_sha256"] == SHA and doc["records"][0]["start"] == 0x2504af0, "wave")
sibling = doc["records"][0]["sites"]
print("node", SHA, "FDE", fde.hex(), "body", digest(target))
reference = candidate(build / "8")
for limit, expected in zip(("default", "6", "7", "8", "9", "10"), (1380, 1339, 1347, 1347, 1347, 1389)):
    body, rows = candidate(build / limit)
    mask = fields(body, rows)
    match = equal(body, mask)
    print(limit, len(body), digest(body), "mask", len(mask), "match", match)
    check(len(body) == expected and match == (expected == 1347), "unexpected result")
    if match:
        check((body, rows) == reference, "different passing objects")
    if limit in ("default", "8"):
        print("object body", body.hex())
        print("mask starts", *(hex(i) for i, _, _ in rows))
        if match:
            print("target body", target.hex())
            audit(rows, target, True)
            print("equal outside fields", len(target) - len(mask), "raw", sum(a == b for a, b in zip(body, target)))
            for i in range(len(body)):
                if i not in mask:
                    bad = bytearray(body)
                    bad[i] ^= 1
                    check(not equal(bad, mask), "accepted flip")
            redirected = bytearray(target)
            struct.pack_into("<i", redirected, 0x511, 0x64e5c00 - BASE - 0x515)
            try:
                audit(rows, redirected)
            except ValueError as exc:
                check(str(exc) == "Arc edge", "unexpected failure")
            else:
                raise ValueError("accepted observer slot")
            print("rejected 1231 non-field flips and redirected Arc call")
