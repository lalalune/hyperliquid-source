#!/usr/bin/env python3
"""RE-008 #3926: where node #115's consensus constructor 0x2e1b6b0 gets the vote pacing byte.

0x2e1cf14 stores bpl at [rsp+0x18f4], byte 0xbd4 of the 0xbd8-byte state image at rsp+0xd20
that 0x2e1cf68 copies out. ebp is loaded from [rsp+0x54] (0x2e1cb32, 0x2e1cb53), whose only
store is ebx at 0x2e1bb76, set by the search 0x2e1b96f..0x2e1ba64. The script checks these
instructions with a Capstone sweep of the exact FDE, names the two import slots from the
ELF relocations, and interprets the search with tools/x86_115.py over B-tree vectors.
The binary is only read. Writes facts.tsv, search.tsv and controls.tsv with --write.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402
import capstone  # noqa: E402
from capstone import x86_const as X  # noqa: E402

CTOR, CTOR_END = 0x2E1B6B0, 0x2E1DA0E
SEARCH, SEARCH_END = 0x2E1B96F, 0x2E1BA64
FOUND, EMPTY, LEAF_MISS = 0x2E1BA51, 0x2E1BA62, 0x2E1BDAF
MEMCMP_SLOT, MEMCPY_SLOT = 0x64DFB50, 0x64DF508
MEMCMP_MARK = x.MARK_BASE + 0x600
RSP = x.STACK_TOP - 0x4000  # 16-byte aligned; [rsp+0x1ab8] stays inside the stack window
NODES = x.HEAP_BASE + 0x1000
SELF = bytes(range(0x31, 0x31 + 20))

# (address, Capstone text) of each instruction the claims rest on.
ANCHORS = [
    (0x2E1B6D0, "mov rbx, rsi"),  # rbx = the constructor's second argument
    (0x2E1B6DB, "add rsi, 0x110"),
    (0x2E1B6E2, "lea rdi, [rsp + 0xa18]"),
    (0x2E1B6EA, "mov r14, qword ptr [rip + 0x36c3e17]"),  # memcpy, slot 0x64df508
    (0x2E1B6F1, "mov edx, 0xb8"),
    (0x2E1B6F9, "lea rsi, [rbx + 0x40]"),
    (0x2E1B6FD, "lea rdi, [rsp + 0x1a40]"),
    (0x2E1B705, "mov edx, 0x90"),
    (0x2E1B91C, "movups xmm0, xmmword ptr [rsp + 0xab8]"),  # argument +0x1b0, 16 bytes
    (0x2E1B924, "movaps xmmword ptr [rsp + 0xf0], xmm0"),
    (0x2E1B92C, "mov eax, dword ptr [rsp + 0xac8]"),  # argument +0x1c0, 4 bytes
    (0x2E1B933, "mov dword ptr [rsp + 0x100], eax"),
    (0x2E1B98D, "mov rax, qword ptr [rsp + 0x1ab0]"),  # argument +0xb0: root
    (0x2E1B9AB, "mov r15, qword ptr [rsp + 0x1ab8]"),  # argument +0xb8: height
    (0x2E1B9BB, "mov r13, qword ptr [rip + 0x36c418e]"),  # memcmp, slot 0x64dfb50
    (0x2E1B9F9, "mov edx, 0x14"),
    (0x2E1BA51, "mov bl, 1"),
    (0x2E1BA62, "xor ebx, ebx"),
    (0x2E1BDAF, "xor ebx, ebx"),
    (0x2E1BB76, "mov dword ptr [rsp + 0x54], ebx"),
    (0x2E1CB32, "mov ebp, dword ptr [rsp + 0x54]"),
    (0x2E1CB53, "mov ebp, dword ptr [rsp + 0x54]"),
    (0x2E1CCEA, "mov eax, dword ptr [rsp + 0x100]"),
    (0x2E1CCF1, "mov dword ptr [rsp + 0x18f0], eax"),  # state +0xbd0
    (0x2E1CCF8, "movaps xmm0, xmmword ptr [rsp + 0xf0]"),
    (0x2E1CD00, "movaps xmmword ptr [rsp + 0x18e0], xmm0"),  # state +0xbc0
    (0x2E1CF14, "mov byte ptr [rsp + 0x18f4], bpl"),  # state +0xbd4
    (0x2E1CF58, "lea rsi, [rsp + 0xd20]"),
    (0x2E1CF60, "mov edx, 0xbd8"),
    (0x2E1CF68, "call qword ptr [rip + 0x36c259a]"),  # memcpy, slot 0x64df508
]
BP_REGS = {X.X86_REG_RBP, X.X86_REG_EBP, X.X86_REG_BP, X.X86_REG_BPL}


class EvidenceError(RuntimeError):
    pass


def require(cond, message):
    if not cond:
        raise EvidenceError(message)


def rip_target(insn):
    return insn.address + insn.size + int(insn.op_str.split("rip + ")[1].split("]")[0], 16)


def dynamic_names(blob):
    """GLOB_DAT relocation offset -> dynamic symbol name, from the section headers."""
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    headers = [struct.unpack_from("<IIQQQQIIQQ", blob, shoff + i * shentsize) for i in range(shnum)]
    names = headers[shstrndx][4]

    def name_at(table, at):
        end = blob.find(b"\0", table + at)
        return bytes(blob[table + at:end]).decode()

    sections = {name_at(names, h[0]): h for h in headers}
    rela, dynsym, dynstr = sections[".rela.dyn"], sections[".dynsym"], sections[".dynstr"]
    out = {}
    for off in range(rela[4], rela[4] + rela[5], 24):
        r_offset, r_info, _ = struct.unpack_from("<QQq", blob, off)
        if r_info & 0xFFFFFFFF == 6:  # R_X86_64_GLOB_DAT
            st_name, = struct.unpack_from("<I", blob, dynsym[4] + (r_info >> 32) * 24)
            out[r_offset] = name_at(dynstr[4], st_name)
    return out


def static_facts(img):
    s, e = img.exact_fde(CTOR)
    require((s, e) == (CTOR, CTOR_END), f"constructor extent {s:#x}..{e:#x}")
    body = bytes(img.blob[img.offset(s):img.offset(e)])
    rows = [("fde", f"{s:#x}", f"{e:#x}", str(e - s), hashlib.sha256(body).hexdigest())]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(body, s))
    require(insns and insns[-1].address + insns[-1].size == e, "linear sweep did not reach the FDE end")
    text = {i.address: f"{i.mnemonic} {i.op_str}" for i in insns}
    bad = [(hex(va), text.get(va), want) for va, want in ANCHORS if text.get(va) != want]
    require(not bad, f"anchors differ: {bad}")
    rows += [("anchor", f"{va:#x}", want, "-", "-") for va, want in ANCHORS]
    slot = {va: rip_target(i) for i in insns for va in (i.address,) if "rip + " in i.op_str}
    require(slot[0x2E1B6EA] == MEMCPY_SLOT and slot[0x2E1CF68] == MEMCPY_SLOT, "memcpy slot")
    require(slot[0x2E1B9BB] == MEMCMP_SLOT, "memcmp slot")
    names = dynamic_names(img.blob)
    require(names.get(MEMCMP_SLOT) == "memcmp" and names.get(MEMCPY_SLOT) == "memcpy", "import names")
    rows += [("import", f"{MEMCMP_SLOT:#x}", "GLOB_DAT", "memcmp", "-"),
             ("import", f"{MEMCPY_SLOT:#x}", "GLOB_DAT", "memcpy", "-")]
    # Every access to [rsp + 0x54] in the function: one store, two loads.
    stores = [i.address for i in insns if i.op_str.startswith("dword ptr [rsp + 0x54],")]
    loads = [i.address for i in insns if i.op_str.endswith(", dword ptr [rsp + 0x54]")]
    other = [i.address for i in insns if "[rsp + 0x54]" in i.op_str and i.address not in stores + loads]
    require((stores, loads, other) == ([0x2E1BB76], [0x2E1CB32, 0x2E1CB53], []), "rsp+0x54 accesses")
    rows.append(("rsp+0x54", "store", ",".join(map(hex, stores)), "loads", ",".join(map(hex, loads))))
    # No instruction between the second load and the byte store writes rbp or a part of it.
    between = [i for i in insns if 0x2E1CB53 < i.address < 0x2E1CF14]
    writes = [i.address for i in between if BP_REGS & set(i.regs_access()[1])]
    require(not writes and not any(i.mnemonic == "ret" for i in between), f"rbp writes {writes}")
    calls = sum(i.mnemonic == "call" for i in between)
    rows.append(("rbp-live", "0x2e1cb53", "0x2e1cf14", f"{len(between)} insns, {calls} calls", "no rbp write"))
    return rows


class Search:
    """The search fragment from 0x2e1b96f to 0x2e1ba64 with memcmp as the only callee."""

    def __init__(self, img, patches=None):
        m = x.Machine(img, patches)
        m.memory.statics[MEMCMP_SLOT] = MEMCMP_MARK
        m.slots[MEMCMP_MARK] = self.on_memcmp
        m.memory.reset()
        self.m, self.compares, self.next_node = m, 0, NODES

    def on_memcmp(self, cpu):
        r, mem = cpu.regs, cpu.memory
        a, b = mem.bytes_at(r[x.RDI], r[x.RDX]), mem.bytes_at(r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = 0 if a == b else 1 if a > b else x.MASK[8]
        self.compares += 1

    def node(self, keys, children=()):
        """A B-tree node: keys of 20 bytes from +0x8, length u16 at +0xe6, edges from +0xe8."""
        at, mem = self.next_node, self.m.memory
        self.next_node += 0x200
        mem.write(at, 8, 0)
        for i, key in enumerate(keys):
            mem.put_bytes(at + 8 + 20 * i, key)
        mem.write(at + 0xE4, 2, 0)
        mem.write(at + 0xE6, 2, len(keys))
        for i, child in enumerate(children):
            mem.write(at + 0xE8 + 8 * i, 8, child)
        return at

    def run(self, root, height, key):
        m, mem = self.m, self.m.memory
        mem.put_bytes(RSP + 0xF0, key[:16])
        mem.put_bytes(RSP + 0x100, key[16:])
        mem.write(RSP + 0x1AB0, 8, root)
        mem.write(RSP + 0x1AB8, 8, height)
        m.regs = [x.POISON] * 16
        m.regs[x.RSP] = RSP
        m.seen = set()
        pc = SEARCH
        for _ in range(10_000):
            if pc == SEARCH_END:
                break
            row = m.cache.get(pc)
            if row is None:
                row = m.cache[pc] = x.decode(m.read_code, pc)
            m.seen.add(pc)
            pc = m.step(row)
        require(pc == SEARCH_END, "search did not reach 0x2e1ba64")
        path = "found" if FOUND in m.seen else "empty" if EMPTY in m.seen else \
            "leaf_miss" if LEAF_MISS in m.seen else "?"
        return m.regs[x.RBX] & 0xFF, path


def key(first, last=None):
    k = bytearray(SELF)
    k[0] = first
    if last is not None:
        k[19] = last
    return bytes(k)


def cases():
    """(id, tree, key): 'empty', a leaf of three keys, or a root key over two leaves."""
    near = key(0x31, SELF[19] ^ 1)
    return [
        ("P01", "empty", SELF), ("P02", "leaf", SELF), ("P03", "leaf", key(0x10)),
        ("P04", "leaf", key(0x50)), ("P05", "leaf", key(0x20)), ("P06", "leaf", key(0x05)),
        ("P07", "leaf", key(0x60)), ("P08", "leaf", near), ("P09", "two", key(0x40)),
        ("P10", "two", SELF), ("P11", "two", key(0x60)), ("P12", "two", key(0x45)),
        ("P13", "two", key(0x05)), ("P14", "two", near),
    ]


def tree_keys(tree):
    return {"empty": [], "leaf": [key(0x10), SELF, key(0x50)],
            "two": [key(0x10), SELF, key(0x40), key(0x50), key(0x60)]}[tree]


def search_table(img, patches=None):
    rows = []
    for ident, tree, k in cases():
        s = Search(img, patches)
        if tree == "empty":
            root, height = 0, 0
        elif tree == "leaf":
            root, height = s.node([key(0x10), SELF, key(0x50)]), 0
        else:
            left, right = s.node([key(0x10), SELF]), s.node([key(0x50), key(0x60)])
            root, height = s.node([key(0x40)], [left, right]), 1
        try:
            byte, path = s.run(root, height, k)
            rows.append((ident, tree, k.hex(), str(int(k in tree_keys(tree))), str(byte), path,
                         str(s.compares)))
        except (x.Halt, EvidenceError) as exc:
            rows.append((ident, tree, k.hex(), str(int(k in tree_keys(tree))), "halt",
                         type(exc).__name__, "-"))
    return rows


CONTROLS = [
    ("K1", 0x2E1BA52, "01", "00", "a hit stores 0"),
    ("K2", 0x2E1B9FA, "14", "13", "memcmp over 19 bytes"),
    ("K3", 0x2E1BA1D, "74", "75", "je->jne after the Greater test"),
]


def control_table(img, base):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        changed = [a[0] for a, b in zip(base, search_table(img, patches)) if a != b]
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed)))
    return rows


def tsv(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = x.load_image()
    base = search_table(img)
    for row in base:
        require(row[3] == row[4], f"{row[0]}: emulated {row[4]} for membership {row[3]}")
    texts = {
        "facts.tsv": tsv(("kind", "a", "b", "c", "d"), static_facts(img)),
        "search.tsv": tsv(("id", "tree", "key", "member", "byte", "path", "memcmp_calls"), base),
        "controls.tsv": tsv(("id", "va", "old", "new", "label", "changed", "vectors"),
                            control_table(img, base)),
    }
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == text, f"{name} differs from the binary")
    print(f"search vectors {len(base)}; controls {len(CONTROLS)} detected")
    print("OK")


if __name__ == "__main__":
    main()
