"""Static replay of the elapsed double's two output paths, ELF virtual addresses."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import NODE, HELPER, extract, decode, require, show

TEXT, MAP, FORMAT = 0x5eefda0, 0x5ef8360, 0x5eec680
ends = {HELPER: 0x5eee5a5, TEXT: 0x5ef0360, MAP: 0x5ef94ee, FORMAT: 0x5eec7e5}
bodies = extract(ends)
seen = set()
for suffix in ("01", "02"):
    path = Path(f"research/byte-windows/dep-native-libraries-{suffix}.json")
    for w in json.loads(path.read_bytes())["windows"]:
        start = w["start"]
        if start not in ends:
            continue
        require(start not in seen and w["target"] == "node115" and
                w["end"] == ends[start], "window")
        seen.add(start)
        src = w["source"]
        with open(src["path"], "rb") as stream:
            stream.seek(src["offset"])
            raw = stream.read(ends[start]-start)
        require(raw == bodies[start] and hashlib.sha256(raw).hexdigest() ==
                src["body_sha256"] == w["target_body_sha256"], "full comparison")
        print(w["id"], src["path"], src["offset"], len(raw), "raw equal")
require(seen == ends.keys(), "missing source")
sections = subprocess.check_output(["readelf", "-WS", NODE], text=True).splitlines()
rels = {}
for row in subprocess.check_output(["readelf", "-rW", NODE], text=True).splitlines():
    if "R_X86_64_" in row:
        rels[int(row.split()[0], 16)] = row


def window(name, va, length):
    line, = (s for s in sections if f" {name} " in s)
    addr, off, size = [int(v, 16) for v in line.split()[3:6]]
    require(addr <= va and va+length <= addr+size, name)
    with NODE.open("rb") as f:
        f.seek(off+va-addr)
        return f.read(length)


def rip(i):
    require("[rip " in i.op_str, "relative addressing")
    return i.address+i.size+int.from_bytes(i.bytes[-4:], "little", signed=True)


def binding(slot, kind, symbol):
    fields = rels.get(slot, "").split()
    require(fields[2:3] == ["R_X86_64_"+kind] and fields[4:] == [symbol, "+", "0"],
            "import "+symbol)


def validate(b, fmt, stubs, verbose=False):
    code = {i.address: i for va, data in b.items() for i in decode(data, va)}
    for va, dest in [(0x5eeff28, HELPER), (0x5ef841f, HELPER), (0x5ef845e, FORMAT)]:
        require((code[va].mnemonic, code[va].op_str) == ("call", hex(dest)), "direct call")
    for call, symbol in imports.items():
        i = code[call]
        require(i.mnemonic == "call", "call")
        addr = int(i.op_str, 16)
        require(addr in stubs, "PLT target")
        j, = decode(stubs[addr], addr)
        require(j.mnemonic == "jmp", "PLT jump")
        slot = rip(j)
        binding(slot, "JUMP_SLOT", symbol)
        if verbose:
            show([i, j])
            print(rels[slot])
    slot = rip(code[0x5ef8445])
    binding(slot, "GLOB_DAT", "vsnprintf@GLIBC_2.2.5")
    require(rip(code[0x5ef844c]) == rip(code[0x5eec717]) == 0x432165 and
            fmt == b"%f\0", "format")
    for va, expected in checks.items():
        i = code[va]
        require(i.mnemonic+" "+i.op_str == expected, hex(va))
    if verbose:
        print(rels[slot], "format 0x432165", fmt.hex())
        show([i for va, i in sorted(code.items()) if
              0x5ef8436 <= va <= 0x5ef845e or 0x5eeff1a <= va <= 0x5eeff4a or
              FORMAT <= va < ends[FORMAT]])


imports = {
    0x5eeff20: "_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l@GLIBCXX_3.4.9",
    0x5eeff4a: "_ZNSo9_M_insertIdEERSoT_@GLIBCXX_3.4.9",
    0x5eec75e: "__vsnprintf_chk@GLIBC_2.3.4",
    0x5eec7a9: "memcpy@GLIBC_2.14",
}
checks = {
    0x5eeff1d: "mov r12, rax", 0x5eeff3f: "mov rdi, r12",
    0x5ef8440: "mov eax, 1", 0x5eec6a1: "test al, al",
    0x5eec6a3: "je 0x5eec6cb", 0x5eec6a5: "movaps xmmword ptr [rbp - 0xa0], xmm0",
    0x5eec708: "mov ecx, 0x148", 0x5eec712: "mov esi, 0x148",
    0x5eec73c: "lea r9, [rbp - 0xf0]", 0x5eec743: "lea rax, [rbp - 0xd0]",
    0x5eec74d: "mov qword ptr [rbp - 0xe0], rax",
    0x5eec754: "mov dword ptr [rbp - 0xec], 0x30",
    0x5eec77c: "cmp eax, 0xf", 0x5eec77f: "jle 0x5eec7a3",
    0x5eec7b8: "mov qword ptr [rbx + 8], rax",
    0x5eec7bc: "mov byte ptr [rdx + rax], 0",
}
stubs = {a: window(".plt", a, 6) for a in (0x63f10f0, 0x63f12c0, 0x63f1340, 0x63f0a60)}
fmt = window(".rodata", 0x432165, 3)
validate(bodies, fmt, stubs, True)


def reject(name, expected, b=bodies, data=fmt, plt=stubs):
    try:
        validate(b, data, plt)
    except ValueError as exc:
        require(str(exc) == expected, str(exc))
        print("rejected", name, expected)
        return
    raise ValueError("accepted "+name)


for base, va, offset, bit, name in [
        (MAP, 0x5ef8440, 1, 1, "skip vector saves"),
        (FORMAT, 0x5eec754, 6, 0x10, "wrong FP slot"),
        (FORMAT, 0x5eec77c, 2, 8, "short limit below eight")]:
    copy = bytearray(bodies[base])
    copy[va-base+offset] ^= bit
    reject(name, hex(va), b={**bodies, base: bytes(copy)})
reject("specifier", "format", data=b"%g\0")
for stub, call in [(0x63f12c0, 0x5eeff4a), (0x63f1340, 0x5eec75e)]:
    copy = bytearray(stubs[stub])
    copy[2] ^= 8
    reject("adjacent slot", "import "+imports[call], plt={**stubs, stub: bytes(copy)})
