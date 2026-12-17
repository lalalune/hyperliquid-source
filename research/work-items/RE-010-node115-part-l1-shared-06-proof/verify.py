"""Static comparison only. Run from repository root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x38bcaa0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(raw, start):
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    return ins


def body(elf, fde, cie, expected, size):
    # #115 CIE R encoding is pcrel sdata4. Check actual FDE fields.
    eh = elf.get_section_by_name(".eh_frame")
    offset = fde - eh["sh_addr"]
    length, back, delta, span = struct.unpack_from("<IIiI", eh.data(), offset)
    assert length >= 12 and fde + 4 - back == cie
    start = fde + 8 + delta
    assert (start, span) == (expected, size)
    print(f"FDE {fde:#x} [{start:#x}, {start+span:#x}) {span}")
    return read(elf, start, span)


def read(elf, va, count):
    off, = elf.address_offsets(va, count)
    elf.stream.seek(off)
    return elf.stream.read(count)


def rip(i):
    return i.address + i.size + i.disp


def compare(raw, obj):
    # Pair by fallthrough and taken edge, never by sorting mnemonics.
    target = decode(raw, BASE)
    source = decode(obj, 0)
    pending = [(BASE, 0)]
    pairs = {}
    refs = {}
    branches = 0
    while pending:
        a, b = pending.pop()
        if a in pairs:
            assert pairs[a] == b
            continue
        pairs[a] = b
        x, y = target[a], source[b]
        assert x.mnemonic == y.mnemonic, hex(a)
        if x.group(cs.CS_GRP_JUMP):
            assert x.mnemonic in ("jo", "jno", "jne")
            pending.append((x.operands[0].imm, y.operands[0].imm))
            branches += 1
        elif "rip" in x.op_str:
            assert x.disp_size == y.disp_size == 4 and y.disp == 0
            assert x.bytes[:-4] == y.bytes[:-4]
            refs[b + y.disp_offset] = rip(x)
        else:
            assert x.bytes == y.bytes, hex(a)
        if x.mnemonic != "ret":
            pending.append((a + x.size, b + y.size))
    assert pairs.keys() == target.keys()
    assert set(pairs.values()) == source.keys() and len(pairs) == len(source)
    assert refs == {0x44: 0x64f01d8, 0x7d: 0x64f01c0, 0x90: 0x64f01d8,
                    0x97: 0x63fe250, 0x9e: 0x63fe278, 0xb0: 0x64df9f0}
    return pairs, branches


def main():
    data = NODE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA
    print("RE-010 #3914 node #115", SHA, "capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(data))
    caller = decode(body(elf, 0x121e084, 0x103d604, 0x38bc000, 2705), 0x38bc000)
    raw = body(elf, 0xe332dc, 0xca6ed8, BASE, 212)
    assert caller[0x38bc873].op_str == "0x434f660"
    assert caller[0x38bc87c].op_str == "0x38bc893"
    assert caller[0x38bc886].mnemonic == "call" and caller[0x38bc886].op_str == hex(BASE)
    for a, i in caller.items():
        if 0x38bc873 <= a <= 0x38bc88d:
            print(hex(a), i.mnemonic, i.op_str)
    assert read(elf, 0x64f01d8, 4) == bytes([3, 0, 0, 0])
    expected = {0x64df9f0: 0x5c87d50, 0x63fe268: 0x1568980, 0x63fe270: 0x155fd80,
                0x64f01c0: 0x1568de0, 0x63fe278: 0x44e31f}
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_entsize"] == 24
    assert {a: v for a, t, v in struct.iter_unpack("<QQq", rela.data())
            if a in expected and t == 8} == expected
    print("RELATIVE", [(hex(k), hex(v)) for k, v in expected.items()])
    print(read(elf, 0x44e31f, 76).decode())
    out = Path("work/06/band.o")
    out.parent.mkdir(parents=True, exist_ok=True)
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    subprocess.run(rust + ["-O", "--edition=2021", "--crate-type", "lib", "--emit",
                           "obj", HERE / "band.rs", "-o", out], check=True)
    compiled = ELFFile(io.BytesIO(out.read_bytes()))
    obj = compiled.get_section_by_name(".text.band").data()
    rel = compiled.get_section_by_name(".rela.text.band")
    assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rel.iter_relocations()] == [
        (68, 2, 20), (125, 2, -4), (144, 2, 20), (151, 2, -4), (158, 2, -4), (176, 9, -4)]
    symbols = compiled.get_section(rel["sh_link"])
    syms = [symbols.get_symbol(r["r_info_sym"]) for r in rel.iter_relocations()]
    assert len({sym["st_shndx"] for sym in syms[:3]}) == 1
    assert "STATE" in compiled.get_section(syms[0]["st_shndx"]).name
    assert "Once4call" in syms[-1].name
    for name, buf in (("target", raw), ("object", obj)):
        print(name, len(buf), hashlib.sha256(buf).hexdigest(), buf.hex())
    pairs, jumps = compare(raw, obj)
    print("paired instructions", len(pairs), "conditional branches", jumps, "RIP refs 6")
    print("target VA / object offset / target disassembly")
    for a, i in decode(raw, BASE).items():
        print(f"{a:x} {pairs[a]:02x} {i.mnemonic} {i.op_str}".rstrip())
    for va, old, new in [(0x38bcafa, 0x75, 0x74), (0x38bcae8, 0x93, 0x97),
                         (0x38bcafb, 1, 0)]:
        corrupt = bytearray(raw)
        assert corrupt[va-BASE] == old
        corrupt[va-BASE] = new
        try:
            compare(bytes(corrupt), obj)
        except AssertionError:
            print(f"rejected {va:#x} {old:02x}->{new:02x}")
        else:
            raise RuntimeError("accepted corrupt body")


if __name__ == "__main__":
    main()
