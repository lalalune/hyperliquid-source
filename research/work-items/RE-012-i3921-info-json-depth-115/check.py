"""Check the reader budget and both recursive edges against the pinned #115 ELF."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / "artifacts/node/115/hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# The outer tagged map, its non-tag value, and the recursive array and map
# visitors. Check the direct call instruction and destination at each edge.
CALLS = {
    0x2E45C2A: 0x2692440,
    0x2692488: 0x273EBC0,
    0x273EBFC: 0x26F8C40,
    0x26F91B5: 0x1FB0D00,
    0x1FB0E52: 0x1DBDB50,
    0x1DBDBFC: 0x26FC5C0,
    0x26FC64E: 0x2631FC0,
    0x2632165: 0x21E2490,
    0x21E250D: 0x26EC830,
    0x26EC8A8: 0x1DE45A0,
    0x1DE45E7: 0x26FC5C0,
    0x26324AF: 0x21E0CF0,
    0x21E0E38: 0x1DBDB50,
    # Both number signs enter the same integer parser. Direct and
    # fractional exponent suffixes converge on the same scale check.
    0x2632238: 0x1D761F0,
    0x2632279: 0x1D761F0,
    0x1D7630A: 0x1D75B50,
    0x1D75EE4: 0x1D76760,
    0x1D76031: 0x1D76760,
}
SITES = {
    0x2E45C13: "mov word ptr [rsp + 0x88], 0x8000",
    0x2E45C25: "lea rsi, [rsp + 0x50]",
    0x2692460: "mov qword ptr [rsp + 0x88], rsi",
    0x2692483: "lea rsi, [rsp + 0x60]",
    0x26F8C75: "mov rdi, qword ptr [rsi + 0x28]",
    0x26F9180: "mov qword ptr [rsp + 0x18], rdi",
    0x1FB0E49: "lea rsi, [rbx + 0x18]",
    0x1DBDB5D: "mov rdx, qword ptr [rsi]",
    0x26FC5F1: "mov rsi, qword ptr [rsi + 0x28]",
    0x2631FF4: "mov rdi, qword ptr [rsi + 0x28]",
    0x2F07461: "mov bp, 0x190",
    0x1D76262: "movabs r8, 0x1999999999999998",
    0x1D762CF: "cmp r11b, 5",
    0x1D7681A: "cmp r11b, 7",
    0x1D7689F: "cmp eax, 0x135",
    0x1D768C6: "jnp 0x1d76924",
    0x1D768CB: "jns 0x1d76975",
    0x1D768EE: "mov rcx, qword ptr [rip + 0x476aa3b]",
    0x1D768F5: "movsd xmm1, qword ptr [rcx + rax*8]",
    0x1D768FF: "mulsd xmm0, xmm1",
    0x1D76915: "movabs rax, 0x7ff0000000000000",
    0x1D76922: "je 0x1d76975",
    0x1D76975: "mov qword ptr [rsp], 0xe",
}
# Guard, exhausted path, restoration, location of the error code.
GUARDS = [
    (0x26F914F, 0x26F967B, 0x26F91FB, "[rsp]"),
    (0x2632105, 0x2632782, 0x26321A2, "[rsp + 0x20]"),
    (0x2632446, 0x263279A, 0x26324F5, "[rsp + 0x20]"),
]
TABLES = [
    (0x26F8D93, 0x5F3954, 0x26F8DA4, 0x26F914F),
    (0x26320F4, 0x5F2688, 0x2632105, 0x2632446),
]


def main():
    data = bytearray(NODE.read_bytes())
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("wrong node #115 input")
    with NODE.open("rb") as f:
        elf = ELFFile(f)
        loads = [s.header for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        dyn = elf.get_section_by_name(".rela.dyn").data()
        factors = [addend for slot, kind, addend in iter_unpack("<QQq", dyn)
                   if slot == 0x64E1330 and kind == 8]
        if factors != [0x945558]:
            raise ValueError("unexpected POW10 relocation")

    def offset(va, length):
        for s in loads:
            rel = va - s.p_vaddr
            if 0 <= rel <= s.p_filesz - length:
                return s.p_offset + rel
        raise ValueError(hex(va))

    table = offset(factors[0], 309 * 8)
    expected = b"".join(pack("<d", float(10 ** e)) for e in range(309))
    if data[table:table + len(expected)] != expected:
        raise ValueError("power of ten mismatch")
    print("POW10 0x64e1330 -> 0x945558: 309/309 binary64 entries")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def decode(va):
        pos = offset(va, 15)
        return next(md.disasm(data[pos:pos + 15], va, count=1), None)

    def check():
        bad = set()
        for va, expected in sites.items():
            ins = decode(va)
            if ins is None or f"{ins.mnemonic} {ins.op_str}" != expected:
                bad.add(va)
        for lea, table, array, obj in TABLES:
            ins = decode(lea)
            if (ins is None or ins.mnemonic != "lea"
                    or not ins.op_str.startswith("rsi, [rip ")
                    or lea + ins.size + ins.disp != table):
                bad.add(lea)
            for token, target in (("[", array), ("{", obj)):
                row = table + 4 * (ord(token) - ord("["))
                if table + unpack_from("<i", data, offset(row, 4))[0] != target:
                    bad.add(row)
        return bad

    sites = {**SITES, **{a: f"call {b:#x}" for a, b in CALLS.items()}}
    for start, error, restore, slot in GUARDS:
        sites.update({
            start: "cmp byte ptr [rdi + 0x38], 0",
            start + 4: f"jne {start + 0x1d:#x}",
            start + 6: "movzx ecx, byte ptr [rdi + 0x39]",
            start + 0x12: "dec cl",
            start + 0x14: "mov byte ptr [rdi + 0x39], cl",
            start + 0x17: f"je {error:#x}",
            error: f"mov qword ptr {slot}, 0x18",
            restore: "inc al",
            restore + 2: "mov byte ptr [rdi + 0x39], al",
        })
    if bad := check():
        raise ValueError([hex(v) for v in bad])
    controls = set(sites)
    for lea, table, _, _ in TABLES:
        controls.update((lea, table, table + 128))
    # Change instructions or signed table entries in memory, after digest
    # validation, so the local checks must catch each change themselves.
    for va in sorted(controls):
        pos = offset(va, 1)
        if va in sites or va in {t[0] for t in TABLES}:
            pos += decode(va).size - 1
        data[pos] ^= 1
        if check() != {va}:
            raise ValueError(f"control failed at {va:#x}")
        data[pos] ^= 1
    print(f"node #115 {DIGEST}")
    print(f"{len(controls)} sites verified, {len(controls)} individual mutations detected")


if __name__ == "__main__":
    main()
