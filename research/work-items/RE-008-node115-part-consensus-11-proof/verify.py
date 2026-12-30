"""Offline RE-008 timer rejection path. Run from checkout root."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

node = Path("artifacts/node/115/hl-node")
source = Path("src/node115-consensus-timer-conversion/src/lib.rs")
packet = Path(__file__).resolve().parent
rust = ["rustc", "+1.95.0"]
pad = "_RNvMsa_NtCsgEmfK2I1SDS_4core3fmtNtB5_9Formatter3pad"
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(rust + ["-V"], text=True).strip())
elf = ELFFile(node.open("rb"))
sections = {s.name: s for s in elf.iter_sections()}


def read(section, va, size):
    s = sections[section]
    offset = va - s["sh_addr"]
    assert 0 <= offset <= s["sh_size"] - size
    elf.stream.seek(s["sh_offset"] + offset)
    return elf.stream.read(size)


def fde(addr, start, size, expected):
    delta, length = struct.unpack("<iI", read(".eh_frame", addr + 8, 8))
    assert (addr + 8 + delta, length) == (start, size)
    body = read(".text", start, size)
    assert hashlib.sha256(body).hexdigest() == expected
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    print("FDE", hex(addr), hex(start), size, len(ins), expected)
    return body, ins


def rip(i):
    assert i.disp_size == 4 and "rip" in i.op_str
    return i.address + i.size + i.disp


_, timer = fde(0x1306804, 0x4eca5d0, 604,
               "8ed46d0d802b46b9527c8352615507f1b0285aaa2e8ba43848d7cdfe1d4d3305")
base = 0x1689370
target, fmt = fde(0xcc3bf4, base, 50,
                  "5975c3eea037dfe7de55df63b78711e262788e20fa4ff6930384648c872f0085")
for a, i in list(timer.items()) + list(fmt.items()):
    if (a in fmt or a <= 0x4eca608 or 0x4eca629 <= a <= 0x4eca632
            or a in (0x4eca6ad, 0x4eca6b3, 0x4eca731, 0x4eca737)
            or 0x4eca7da <= a <= 0x4eca80b):
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for a, dest in [(0x4eca5e7, 0x4eca7dd), (0x4eca608, 0x4eca612),
                (0x4eca632, 0x4eca6ad), (0x4eca6b3, 0x4eca731),
                (0x4eca737, 0x4eca7da), (0x1689376, 0x168938d)]:
    ins = fmt if a in fmt else timer
    assert ins[a].operands[0].imm == dest and dest in ins
template = rip(timer[0x4eca7f8])
assert template == 0x43b857 and read(".rodata", template, 2) == b"\xc0\x00"
print("panic template", hex(template), "c000")
slots = {rip(timer[0x4eca7ec]): base, rip(timer[0x4eca80b]): 0x1680e80,
         rip(fmt[0x1689387]): 0x167fa70}
assert rip(fmt[0x168939c]) == 0x64df720
rel = [(a, info, v) for a, info, v in struct.iter_unpack("<QQq", sections[".rela.dyn"].data())
       if a in slots]
assert sorted(rel) == sorted((a, 8, v) for a, v in slots.items())
for a, _, v in rel:
    print("RELATIVE", hex(a), hex(v))
assert hashlib.sha256(read(".text", 0x167fa70, 1065)).hexdigest() == (
    "6e5c443fec1c623515213c1faa9263a6b69cec8245df984221aceffd3bd7376a")
messages = {}
for flag, a in [(0, 0x168938d), (1, 0x1689378)]:
    loc = rip(fmt[a])
    n = fmt[a + 7].operands[1].imm
    messages[flag] = read(".rodata", loc, n)
    print(flag, hex(loc), n, messages[flag].decode())


def compare(path, corrupt=False):
    with path.open("rb") as stream:
        obj = ELFFile(stream)
        sec, = (s for s in obj.iter_sections() if s.name.startswith(".rela.text.")
                and "Rejection" in s.name and "Display" in s.name)
        body = obj.get_section(sec["sh_info"]).data()
        symbols = obj.get_section(sec["sh_link"])
        rows = list(sec.iter_relocations())
        assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in rows] == [
            (11, 2, -4), (25, 9, -4), (32, 2, -4), (46, 9, -4)]
        assert len(body) == len(target)
        diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
        print("raw", body.hex(), "diff", diff)
        assert diff == [r["r_offset"] + i for r in rows for i in range(4)]
        linked = bytearray(body)
        for r, site, flag in zip(rows, [8, 23, 29, 44], [1, None, 0, None]):
            sym = symbols.get_symbol(r["r_info_sym"])
            off = r["r_offset"]
            i = fmt[base + site]
            assert off == site + i.disp_offset
            if flag is None:
                assert sym.name == pad, "wrong helper"
                dest = 0x64df720
            else:
                data = obj.get_section(sym["st_shndx"]).data()
                assert sym["st_value"] == 0
                if corrupt and flag == 1:
                    data = data[:-1] + bytes([data[-1] ^ 1])
                assert data == messages[flag], "wrong literal"
                dest = {0: 0x4790e7, 1: 0x479122}[flag]
            assert dest == rip(i)
            struct.pack_into("<i", linked, off, dest + r["r_addend"] - (base + off))
        assert linked == target
        print("34/34 outside relocations, 50/50 at target layout", linked.hex())


with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    lib = root / "libtimer.rlib"
    obj = root / "timer.o"
    build = rust + ["--crate-name=timer", "--crate-type=lib", "--edition=2024", "-O"]
    subprocess.run(build + [source, f"--emit=obj={obj},link={lib}"], check=True)
    compare(obj)
    wrong = root / "wrong.rs"
    wrong.write_text(source.read_text(encoding="utf-8").replace("f.pad(", "f.write_str("), encoding="utf-8")
    bad = root / "wrong.o"
    subprocess.run(build + [wrong, "--emit=obj", "-o", bad], check=True)
    for path, flip, reason in [(obj, True, "wrong literal"), (bad, False, "wrong helper")]:
        try:
            compare(path, flip)
        except AssertionError as exc:
            assert str(exc) == reason
            print("rejected", reason)
        else:
            raise AssertionError("accepted mutation")
    exe = root / "probe"
    subprocess.run(rust + ["--edition=2024", packet / "probe.rs", "--extern",
                           f"timer={lib}", "-o", exe], check=True)
    lines = subprocess.check_output([exe]).splitlines()
    expected = [b"0 0", 0, 0, b"18446744073709549568 0", 1, 1, 1, 1]
    for line, result in zip(lines, expected, strict=True):
        print(line.decode())
        if isinstance(result, int):
            m = messages[result]
            result = b"|".join([m, m.rjust(80), m[:55]])
        assert line.split(b" ", 1)[1] == result
