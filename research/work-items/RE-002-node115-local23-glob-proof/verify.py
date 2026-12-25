"""Offline #115 directory consumer attribution. Run from repository root."""
import hashlib
import io
import re
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile


def require(ok, label):
    if not ok:
        raise ValueError(label)


def pinned(path, digest):
    data = Path(path).read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, path)
    print(digest, path)
    return data


vendor = "src/node115-db/vendor/"
rocks = vendor + "librocksdb-sys-0.11.0+8.1.1/"
glob = vendor + "glob-0.3.4/"
clang = vendor + "clang-sys-1.9.1/build/"
node = pinned("artifacts/node/115/hl-node",
              "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
pinned(glob + "Cargo.toml", "c4b859bffbea146e2d1fd20743653e1447299169fc259430d6a59dd291e00aa1")
lib = pinned(glob + "src/lib.rs", "b51782b436dc3f69cbac50c30a2a816d0866e8822599b7f1215381cdf62a34c1")
common = pinned(clang + "common.rs", "0f2b27eb4891c3ec693e20af7efcac63ec66315ba476ec8af8be552264123e7f")
dynamic = pinned(clang + "dynamic.rs", "d1c96b612a3123971702a64460ef6f5f5e9e3660c774a985168e3f0d955897d0")
manifest = pinned(rocks + "Cargo.toml", "cd87715ea831828a0d0520a99cfa912dfcecbcab976c15af2303d8f7b1849b81")
posix = pinned(rocks + "rocksdb/env/fs_posix.cc",
               "2287b6790fa54e28163564c6380f7e9a5e350608fc3fd3266ec4759885f50418")
require(b'[build-dependencies.glob]\nversion = "0.3"' in manifest, "build edge")
require(b'glob::glob_with(&p, options)' in common and b'children.sort_by' in lib, "glob consumer")
for source, token in [(lib, b'wildcards are either regular'), (lib, b'recursive wildcards must form'),
                      (lib, b'invalid range pattern'), (dynamic, b'libclang-*.so'),
                      (dynamic, b'libclang.so.*')]:
    require(token in source and token not in node, token)
    print("source present, ELF contiguous hits=0", token.decode())

elf = ELFFile(io.BytesIO(node))
require(elf['e_machine'] == 'EM_X86_64' and elf.little_endian, "architecture")


def section(name):
    s = elf.get_section_by_name(name)
    return s['sh_addr'], s.data()


def read(pair, va, n):
    base, data = pair
    off = va - base
    require(0 <= off <= len(data) - n, hex(va))
    return data[off:off+n]


text = section('.text')
plt = section('.plt')
fde = 0x13f9e58
length, back, delta, size = struct.unpack('<IIiI', read(section('.eh_frame'), fde, 16))
start = fde + 8 + delta
require((length, fde+4-back, start, size) == (80, 0x13d7108, 0x60055f0, 1187), "FDE")
rel = elf.get_section_by_name('.rela.dyn')
require(any(r['r_offset'] == 0x64d03d0 and r['r_info_type'] == 8 and r['r_addend'] == start
            for r in rel.iter_relocations()), "relative pointer")
print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) RELATIVE 0x64d03d0 -> {start:#x}")
jumps = elf.get_section_by_name('.rela.plt')
symbols = elf.get_section(jumps['sh_link'])
slots = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name
         for r in jumps.iter_relocations() if r['r_info_type'] == 7}


def resolve(pair, va, opcode):
    raw = read(pair, va, len(opcode)+4)
    require(raw.startswith(opcode), hex(va))
    return va + len(raw) + int.from_bytes(raw[-4:], 'little', signed=True)


for site, name in [(0x600566b, 'opendir'), (0x600567c, '__errno_location'),
                   (0x600569b, 'readdir'), (0x60056fd, 'strlen'), (0x6005807, 'closedir')]:
    stub = resolve(text, site, b'\xe8')
    slot = resolve(plt, stub, b'\xff\x25')
    require(slots[slot] == name, name)
    print(f"{site:#x} -> {stub:#x} -> JUMP_SLOT {slot:#x} {name}")
    if name == 'readdir':
        base, code = text
        hits = [base+m.start() for m in re.finditer(b'\xe8', code[:-4])
                if base+m.start()+5+struct.unpack_from('<i', code, m.end())[0] == stub]
        require(hits == [site], "readdir direct call census")
        print(".text E8 rel32 candidates to readdir stub", len(hits))

body = read(text, start, size)
# Raw observations, no normalized operands. Offsets relative to the FDE start.
checks = {
    0x0e: '4c89c3',  # rbx <- r8
    0x21: '488954242048894c2428',  # dir, opts
    0x73: '488b442420488b38',
    0x80: '4989c44885c00f847f030000',
    0x91: '4989c5',
    0xa0: '41c74500000000004c89e7',
    0xb0: '4989c64885c00f8454010000',
    0xbc: '41807e12044d8d7e137539',
    0xc7: '41807e132e750a41807f010074cb',
    0xd8: '41807e132e751141807f012e750a41807f020074b3',
    0xf0: '488b4424288078510075a5',
    0x105: '4c89ff',
    0x173: '4883430820e923ffffff',
    0x210: '418b5d004c89e7',
    0x21c: '85db0f857c01000085c00f85f4000000',
}


def check_filter(data):
    for off, expected in checks.items():
        require(data.startswith(bytes.fromhex(expected), off), hex(start+off))


check_filter(body)
for off, expected in checks.items():
    print(hex(start+off), body[off:off+len(expected)//2].hex())

directory = posix.split(b'IOStatus GetChildren(', 1)[1].split(b'IOStatus DeleteFile(', 1)[0]
require(b'entry->d_type == DT_DIR' in directory and b'|| opts.do_not_recurse' in directory,
        "directory filter")
addr = resolve(text, 0x6005a33, b'\x48\x8d\x35')
require(read(section('.rodata'), addr, 14) == b'While opendir\0' and
        b'While opendir' in directory, "open diagnostic")
print(hex(addr), "While opendir")
for a, b, c, d, message in [
        (0x60059a9, 0x60059bc, 0x60059c1, 0x60059d0, b'While readdir'),
        (0x600591e, 0x600592d, 0x600593a, 0x6005949, b'While closedir')]:
    buf = bytearray(len(message))
    for ins, store in [(a, b), (c, d)]:
        literal = read(text, ins, 10)
        dest = read(text, store, 5)
        require(literal[:2] == b'\x48\xb8' and dest[:4] == b'\x48\x89\x44\x24', "store")
        i = dest[4] - 0x50
        buf[i:i+8] = literal[2:]
    require(buf == message and message in directory, "diagnostic")
    print(hex(a), hex(c), buf.decode())

bad = bytearray(body)
bad[0x60056e7-start] = 0x50
try:
    check_filter(bad)
except ValueError as exc:
    require(str(exc) == '0x60056e0', "wrong rejection")
    print("PASS rejected opts +0x51 -> +0x50 at 0x60056e7 (in-memory, after hash check)")
else:
    raise ValueError("corrupt filter accepted")
