"""Disjoint #115 inputs. The predictor never receives the three hidden spans."""
from bisect import bisect_right
from io import BytesIO
import struct

import capstone
from elftools.elf.elffile import ELFFile

from layout import ROLES, EVM, RPC
from survey import GROUP, SIZE, Hidden, only, word

assert __debug__


def file_index(elf, address, length):
    return only(address+p["p_offset"]-p["p_vaddr"] for p in elf.iter_segments()
                if p["p_type"] == "PT_LOAD" and p["p_vaddr"] <= address and
                address+length <= p["p_vaddr"]+p["p_filesz"])


def frames(elf):
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    h, base = hdr.data(), hdr["sh_addr"]
    assert h[:4] == b"\1\x1b\3\x3b"
    rows = {base+p: base+f for p, f in struct.iter_unpack("<ii", h[12:])}
    assert len(rows) == word(h, 8) == 135313
    return rows


def prepare(image, shape, fill):
    # Only the previous and next FDE headers and the search index supply
    # placement inputs. The group itself and its FDE/LSDA are then removed.
    elf = ELFFile(BytesIO(image))
    fdes = frames(elf)
    f = fdes[GROUP]
    positions = sorted(fdes.values())
    i = bisect_right(positions, f)
    before, after = positions[i-2], positions[i]
    def neighbor(addr):
        pos = file_index(elf, addr, 21)
        buf = image[pos:pos+21]
        assert buf[16] == 4
        return addr+4-word(buf, 4), addr+17+word(buf, 17)
    cie, prev = neighbor(before)
    another, upper = neighbor(after)
    assert cie == another
    code = bytearray.fromhex(shape["fde_head"] + "00000000" + shape["fde_tail"])
    table = bytes.fromhex(shape["lsda"])
    ls = upper-len(table)
    assert prev < ls and len(code) == after-f and word(code, 12) == SIZE
    assert not any(word(code, o) for o in [4, 8, 17])
    struct.pack_into("<ii", code, 4, f+4-cie, GROUP-f-8)
    struct.pack_into("<i", code, 17, ls-f-17)
    spans = {GROUP: SIZE, f: len(code), ls: len(table)}
    shadow = bytearray(image)
    for at, n in spans.items():
        offset = file_index(elf, at, n)
        shadow[offset:offset+n] = bytes([fill])*n
    return Masked(bytes(shadow), spans), {f: bytes(code), ls: table}


class Masked(Hidden):
    def __init__(self, image, spans):
        self.spans = spans
        self.image = image
        elf = ELFFile(BytesIO(image))
        self.segs = [(p["p_vaddr"], p["p_vaddr"]+p["p_filesz"], p["p_offset"]-p["p_vaddr"])
                     for p in elf.iter_segments() if p["p_type"] == "PT_LOAD"]
        self.start = elf.get_section_by_name(".text")["sh_addr"]
        self.text = elf.get_section_by_name(".text").data()
        self.fde = frames(elf)
        self.starts = sorted(self.fde)
        self.length = {GROUP: SIZE}
        for pc, f in self.fde.items():
            if pc != GROUP:
                row = self.read(f, 16)
                assert f+8+word(row, 8) == pc
                self.length[pc] = word(row, 12)

    def read(self, addr, size):
        assert size >= 0 and all(addr+size <= k or k+n <= addr for k, n in self.spans.items())
        return super().read(addr, size)


def unwind_translation(roots, evidence, pair):
    # One translation per family per section. LLVM emits the two triples in
    # distinct CGUs. No constraint is assumed on inter-CGU distance or sign.
    places = dict(evidence["labelled"], **dict(zip(RPC[:2], pair, strict=True)))
    result = {}
    for members, base in ((RPC, "BLOCKS"), (EVM, "ACCOUNTS")):
        offsets = {}
        anchor = evidence["routers"][places[base]]
        for key, stride in (("fde", 84), ("lsda", 68)):
            delta = anchor[key] - roots[base][key]
            for role in members:
                steps, rest = divmod(roots[role]["pointers"][0] - roots[base]["pointers"][0], 1056)
                assert rest == 0 and roots[role]["length"] == 84
                assert roots[role][key] - roots[base][key] == steps * stride
                assert roots[role][key]+delta == evidence["routers"][places[role]][key]
            offsets[key] = delta
        offsets["text"] = places[base] - roots[base]["pointers"][0]
        result[base] = offsets
    return result


def support(node, evidence):
    # Recompute the nine established placements without consuming any
    # previously resolved constructor body or symbol destinations.
    elf = ELFFile(BytesIO(node.image))
    def same(off):
        return only({r["edges"][off] for r in evidence["routers"].values()})
    daily, hourly = same(0x255), same(0x268)
    copy, resume, panic = same(0x288), same(0x416), same(0x41c)
    assert copy == same(0x2e2)
    dyn = elf.get_section_by_name(".dynsym")
    got = elf.get_section_by_name(".got")
    reloc = {}
    for section in (".rela.dyn", ".rela.plt"):
        for r in elf.get_section_by_name(section).iter_relocations():
            addr, kind = r["r_offset"], r["r_info_type"]
            value = r["r_addend"] if kind == 8 else dyn.get_symbol(r["r_info_sym"]).name
            assert addr not in reloc
            reloc[addr] = (kind, value)
    def slot(a):
        return got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]
    for a in (daily, hourly, panic, copy):
        assert slot(a) and only(k for k in reloc if slot(k) and reloc[k] == reloc[a]) == a
        if a != copy:
            assert reloc[a][0] == 8 and reloc[a][1] in node.fde
    assert reloc[copy] == (6, "memcpy")
    stub = node.read(resume, 6)
    assert stub[:2] == b"\xff\x25" and reloc[resume+6+word(stub, 2)] == (7, "_Unwind_Resume")
    # Select the copy other than the one referenced by the independent owner.
    literal = b"evm_block_and_receipts"
    ro = elf.get_section_by_name(".rodata")
    buf = ro.data()
    assert buf.count(literal) == 2
    starts = {ro["sh_addr"]+i for i in (buf.index(literal), buf.rindex(literal))}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    caller = 0x51cf360
    load = only(i for i in md.disasm(node.read(caller, node.length[caller]), caller)
                if i.address == caller+0x1384)
    assert load.mnemonic == "lea" and "rsi, [rip" in load.op_str
    other = load.address+load.size+load.disp
    literal_at = only(starts-{other})
    blocks = evidence["release_inference"]["blocks"]
    bases = {82: copy, 89: literal_at, 108: daily, 125: hourly, 150: copy, 267: blocks,
             308: blocks, 316: resume, 322: panic}
    return bases, {k: reloc[k] for k in (copy, daily, hourly, panic)}


def patch(shape, bases, complete):
    code = bytearray.fromhex(shape["body"])
    assert len(code) == SIZE and len(shape["fields"]) == 13
    assert set(bases) <= {o for o, _, _ in shape["fields"]}
    for offset, kind, addend in shape["fields"]:
        assert kind in (2, 4, 9) and addend == -4 and code[offset:offset+4] == bytes(4)
        if offset in bases:
            struct.pack_into("<i", code, offset, bases[offset]+addend-GROUP-offset)
        else:
            assert not complete
    return bytes(code)
