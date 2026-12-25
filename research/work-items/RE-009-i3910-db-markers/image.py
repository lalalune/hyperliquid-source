"""Disjoint static witnesses for Linux x86-64 #115. Never executes the capture."""

import re
from bisect import bisect_right
import struct
from hashlib import sha256

import capstone
from elftools.elf.elffile import ELFFile

from objects import field, frame, i32, one, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HUB, READER, MARKER, SHARD, CREATE = 0x1692CA0, 0x16940B0, 0x1696B10, 0x1696DB0, 0x1698C00
RMP = (0x25EABA0, 0x3D525A0, 0x57D0EC0)
IP = 0x5A2EE00
# Role, byte length, prior wave, prior binary offset. Wave 3 is partially placed.
WINDOWS = {
    HUB: ("hub", 841, 9, 0),
    READER: ("reader", 297, 6, 560),
    MARKER: ("marker", 128, 5, 770),
    SHARD: ("shard", 78, 5, 898),
    CREATE: ("create", 264, 9, 841),
    RMP[0]: ("rmp", 326, 4, 42467),
    RMP[1]: ("rmp", 326, 4, 70845),
    RMP[2]: ("rmp", 326, 4, 103379),
    IP: ("ip", 61, 3, 19536),
}


def body(obj):
    return bytes.fromhex(obj["body"])


def datum(obj, offset):
    return bytes.fromhex(obj["data"][hex(offset)]["hex"])


def apply(obj, va, bases):
    """S+A-P. S denotes the slot for GOTPCREL and the stub for external PLT32."""
    out = bytearray(body(obj))
    prev = 0
    for (off, kind, add, _), base in zip(obj["fields"], bases, strict=True):
        require(kind in (2, 4, 9) and prev <= off <= len(out) - 4 and not i32(out, off),
                "unexpected instruction relocation")
        struct.pack_into("<i", out, off, base + add - (va + off))
        prev = off + 4
    return bytes(out)


def dispatch(obj, offset, va, table):
    data = bytearray(datum(obj, offset))
    require(data == bytes(20), "five-way Rust dispatch")
    for index, (off, kind, add, sym) in enumerate(obj["data"][hex(offset)]["refs"]):
        require(kind == 2 and off == index * 4 and sym == obj["symbol"], "case-PC relocation")
        struct.pack_into("<i", data, off, va + add - (table + off))
    return bytes(data)


class Image:
    def __init__(self, stream):
        require(sha256(stream.read()).hexdigest() == SHA, "#115 digest")
        elf = ELFFile(stream)
        require(elf["e_type"] == "ET_DYN" and elf["e_machine"] == "EM_X86_64", "target ABI")
        self.parts, self.dyn, self.edges = {}, {}, {}
        for name in (".eh_frame_hdr", ".eh_frame", ".text", ".plt", ".gcc_except_table",
                     ".data", ".got", ".data.rel.ro", ".rodata"):
            s = elf.get_section_by_name(name)
            self.parts[name] = s["sh_addr"], s.data()
        # No method can read comparison bytes. Even text-wide pattern searches
        # see zeroes in all nine windows. Reopen the file only after prediction.
        va, text = self.parts[".text"]
        buf = bytearray(text)
        for pc, (_, size, _, _) in WINDOWS.items():
            buf[pc - va:pc - va + size] = bytes(size)
        self.parts[".text"] = va, bytes(buf)
        for name in (".rela.dyn", ".rela.plt"):
            s = elf.get_section_by_name(name)
            syms = elf.get_section(s["sh_link"])
            for at, info, add in struct.iter_unpack("<QQq", s.data()):
                kind = info & 0xffffffff
                if kind == 8:
                    self.dyn[at] = add
                elif kind in (6, 7):
                    self.dyn[at] = syms.get_symbol(info >> 32).name
        base, hdr = self.parts[".eh_frame_hdr"]
        require(hdr[:4] == b"\x01\x1b\x03\x3b" and len(hdr) == 12 + 8 * i32(hdr, 8), "unwind index")
        self.index = {base + p: base + q for p, q in struct.iter_unpack("<ii", hdr[12:])}
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True
        self.boundaries = {}

    def read(self, address, length, section=".rodata"):
        base, data = self.parts[section]
        off = address - base
        require(0 <= off <= len(data) - length, "bad " + section + " range")
        return data[off:off + length]

    def ptr(self, address):
        if address in self.dyn:
            return self.dyn[address]
        return int.from_bytes(self.read(address, 8, ".data.rel.ro"), "little")

    def got(self, dest):
        base, got = self.parts[".got"]
        return one(k for k, v in self.dyn.items() if v == dest and base <= k < base + len(got))

    def resume(self):
        slot = one(k for k, v in self.dyn.items() if v == "_Unwind_Resume")
        base, plt = self.parts[".plt"]
        return one(base + i for i in range(0, len(plt), 16) if plt[i:i + 2] == b"\xff\x25"
                   and base + i + 6 + i32(plt, i + 2) == slot)

    def literals(self, raw):
        base, ro = self.parts[".rodata"]
        return [base + m.start() for m in re.finditer(re.escape(raw), ro)]

    def fde(self, pc):
        at = self.index[pc]
        base, eh = self.parts[".eh_frame"]
        f = frame(eh, at - base)
        require(at + 8 + i32(f, 8) == pc and i32(f, 12) > 0, "FDE start")
        return at, f

    def text(self, pc):
        require(pc not in WINDOWS, "attempted target read")
        return self.read(pc, i32(self.fde(pc)[1], 12), ".text")

    def ref(self, pc, delta):
        """Read a particular disjoint PC-relative instruction, with bytes for audit."""
        site = pc + delta
        if pc not in self.boundaries:
            self.boundaries[pc] = {item[0] for item in self.cs.disasm_lite(self.text(pc), pc)}
        require(site in self.boundaries[pc], "non-instruction reference " + hex(site))
        ins = next(self.cs.disasm(self.text(pc)[delta:delta + 15], site, count=1))
        require((ins.disp_size == 4 and "rip" in ins.op_str) or
                (ins.imm_size == 4 and ins.mnemonic in ("call", "jmp")), "PC-relative operand")
        dest = site + ins.size + i32(ins.bytes, ins.size - 4)
        self.edges[hex(site)] = [hex(pc), ins.bytes.hex(), ins.mnemonic, ins.op_str, hex(dest)]
        return dest

    def matches(self, obj):
        """Entire disjoint FDE, ignoring only compiler-declared four-byte operands."""
        raw = body(obj)
        pat, pos = b"", 0
        for off, _, _, _ in obj["fields"]:
            pat += re.escape(raw[pos:off]) + b".{4}"
            pos = off + 4
        pat += re.escape(raw[pos:])
        base, text = self.parts[".text"]
        return [p for m in re.finditer(pat, text, re.S)
                if (p := base + m.start()) in self.index and len(self.text(p)) == len(raw)]

    def disjoint_fields(self, obj, pc):
        """Check a whole sibling body and read only its named linker references."""
        raw = self.text(pc)
        vals = {o: pc + o + i32(raw, o) - a for o, _, a, _ in obj["fields"]}
        require(raw == apply(obj, pc, vals.values()), "sibling shape " + hex(pc))
        return vals

    def incoming(self, candidates):
        # Redaction test: how many equivalent helper copies lack *any* visible
        # direct call/jump/RIP-relative address-take or dynamic reference?
        # This is a bounded scan, not a proof of global reachability.
        starts = sorted(self.index)
        base, text = self.parts[".text"]
        found = {p: [] for p in candidates}
        for k, v in self.dyn.items():
            if v in found:
                found[v].append(hex(k))
        pattern = rb"[\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|[\xe8\xe9]|\xff[\x15\x25]"
        for match in re.finditer(pattern, text):
            end = match.end() + 4
            if end > len(text):
                continue
            target = base + end + i32(text, end - 4)
            if target not in found:
                continue
            site = base + match.start()
            pc = starts[bisect_right(starts, site) - 1]
            if pc + i32(self.fde(pc)[1], 12) < base + end or pc in WINDOWS:
                continue
            if self.ref(pc, site - pc) == target:
                found[target].append(hex(site))
        return found

    def exceptions(self, pc, obj):
        at = self.index[pc]
        has_lsda = bool(obj["lsda"])
        peer = 0x1692FF0 if has_lsda else 0x1697060
        peer_at, peer_fde = self.fde(peer)
        c = peer_at + 4 - i32(peer_fde, 4)
        cie = bytearray.fromhex(obj["cie"])
        fde = bytearray.fromhex(obj["fde"])
        lsda = bytes.fromhex(obj["lsda"])
        ls = 0
        if has_lsda:
            # Immediately next unwind record of this CIE supplies the next LSDA.
            peer = {HUB: 0x1692FF0, MARKER: 0x1696B90, CREATE: 0x1698DC0}[pc]
            nxt, nf = self.fde(peer)
            require(nxt + 4 - i32(nf, 4) == c and nf[16] == 4, "neighbor LSDA")
            ls = nxt + 17 + i32(nf, 17) - len(lsda)
            require(lsda == self.read(ls, len(lsda), ".gcc_except_table"), "LSDA")
            slot = one(k for k, v in self.dyn.items() if v == 0x5CAD7B0)
            struct.pack_into("<i", cie, 19, slot - c - 19)
            struct.pack_into("<i", fde, 17, ls - at - 17)
        # For these streams the final opcode (if any) ends in a nonzero operand.
        # Strip only DW_CFA_nop padding beyond the augmentation and round to 4.
        size = (max(17 + fde[16], len(fde.rstrip(b"\0"))) + 3) & ~3
        trim = len(fde) - size
        require(trim in (0, 4), "unexpected FDE padding")
        fde = fde[:size]
        struct.pack_into("<iii", fde, 0, size - 4, at + 4 - c, pc - at - 8)
        require(i32(fde, 12) == len(body(obj)) and self.fde(pc)[1] == fde, "CFI " + hex(pc))
        require(self.read(c, len(cie), ".eh_frame") == cie, "CIE")
        return dict(fde=hex(at), cie=hex(c), lsda=hex(ls), trim=trim,
                    fde_bytes=fde.hex(), cie_bytes=cie.hex(), lsda_bytes=lsda.hex())
