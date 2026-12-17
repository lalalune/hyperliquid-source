"""MIT. Traverse linked Rust promotion and its error paths from one VA pair."""
from pathlib import Path
from hashlib import sha256
import sys
import json
import struct
import tempfile
import subprocess
from capstone.x86 import X86_REG_RIP, X86_OP_MEM

here = Path(__file__).resolve().parent
root = here.parent
sys.path.insert(0, str(root / 'duration-flat-insert'))
from check import verify_calls, lines, at, slots, decode, show, validate, TARGET
from replay import md, bounds

assert __debug__
workload = root / 'duration-unified/imports.json'
source = root / 'duration-bulk-push/bulk.rs'
driver = root / 'duration-drift-link/driver.rs'


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        folder = Path(tmp)
        (folder / 'imports.json').write_bytes(workload.read_bytes())
        for args, path in [
            (['--crate-type=rlib', '--crate-name=rows', '-Coverflow-checks=yes',
              '-Ccodegen-units=9'], source),
            (['--crate-type=cdylib', '--extern', 'rows=librows.rlib', '-Clto=thin',
              '-Csave-temps', '-Ccodegen-units=16',
              '-Cllvm-args=-thinlto-workload-def=imports.json'], driver)
        ]:
            cmd = ['rustc', '--edition=2021', '-O', *args]
            print(*cmd, path.name)
            subprocess.run([*cmd, path], cwd=tmp, check=True)
        return (folder / 'libdriver.so').read_bytes()


def field(i):
    if i.bytes[0] == 0xe8:
        return i.operands[0].imm, 'direct'
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            assert i.disp_size == 4 and i.disp_offset == i.size - 4
            return i.address + i.size + i.disp, i.mnemonic
    return None, None


def inspect(elf, blob):
    sections = [(r[1], int(r[3], 16), int(r[2], 16), int(r[5], 16))
                for line in lines('objdump', '-h', elf)
                if (r := line.split()) and r[0].isdigit()]
    def read(a, n):
        off, = [pos+a-va for _, va, size, pos in sections if va and va <= a <= va+size-n]
        return blob[off:off+n]

    symbols = {int(r[0], 16): (r[3], int(r[1], 16))
               for line in lines('nm', '-S', elf)
               if len(r := line.split()) == 4 and r[2] in ('t', 'T')}
    rel = {}
    for line in lines('readelf', '-Wr', elf):
        r = line.split()
        if len(r) >= 4 and r[2] == 'R_X86_64_RELATIVE':
            rel[int(r[0], 16)] = int(r[3], 16)
        elif len(r) >= 5 and r[2] in ('R_X86_64_GLOB_DAT', 'R_X86_64_JUMP_SLOT'):
            rel[int(r[0], 16)] = r[4]

    start, = [a for a, (name, _) in symbols.items() if name == 'promote']
    queue = [(start, 0x387e760)]
    seen, links, inverse = {}, {}, {}
    counts = dict(bodies=0, bytes=0, fields=0, raw_diff=0, placed_diff=0)
    def bind(a, b):
        assert links.setdefault(a, b) == b and inverse.setdefault(b, a) == a

    def pair(a, b, n):
        left, right = read(a, n), at(b, n)
        print('data', hex(a), hex(b), n, left.hex(), right.hex())
        assert left == right and len(left) == n
        assert bytes([left[0] ^ 1]) + left[1:] != right

    while queue:
        a, b = queue.pop(0)
        bind(a, b)
        if a in seen:
            continue
        name, n = symbols[a]
        print('linked', hex(a), hex(b), name, n, bounds.get(b, b)-b)
        seen[a] = b
        if any(name.endswith(x) for x in ('rust_begin_unwind', '8rust_oom0B5_', '12pad_integral')):
            continue
        target = decode(b)
        show(target)
        raw = read(a, n)
        expected = b''.join(i.bytes for i in target)
        print('raw', raw.hex())
        assert n == len(expected)
        placed = bytearray(raw)
        fields = []
        for x, y in zip(md.disasm(raw, a), target, strict=True):
            assert x.address-a == y.address-b and x.size == y.size
            u, mode = field(x)
            v, other = field(y)
            assert mode == other
            if mode is None:
                continue
            bind(u, v)
            p = x.address-a+x.size-4
            fields.append(p)
            print('edge', hex(x.address), hex(y.address), mode, hex(u), hex(v))
            struct.pack_into('<i', placed, p, v-y.address-y.size)
            if mode == 'direct':
                if u in symbols:
                    queue.append((u, v))
                else:
                    jump = next(md.disasm(read(u, 6), u))
                    assert jump.mnemonic == 'jmp' and rel[field(jump)[0]] == '_Unwind_Resume@GCC_3.0'
                    assert v == 0x63f0a50
            elif mode == 'lea':
                if u in rel:
                    pair(u+8, v+8, 16)
                    length = int.from_bytes(read(u+8, 8), 'little')
                    pair(rel[u], slots[v], length)
                elif 'slice_index_fail' in name:
                    pair(u, v, read(u, 96).index(0)+1)
                else:
                    sizes = {0x797e52: 40, 0x797ea1: 51, 0x797ed4: 39, 0x797df5: 40,
                             0x797cfc: 25, 0x4585c0: 32, 0x7c95f1: 9, 0x456d73: 17, 0x46ea12: 200}
                    sizes.update({0x46e992: 43, 0x478e58: 76})
                    size = sizes[v]
                    pair(u, v, size)
            else:
                assert mode in ('mov', 'call')
                if isinstance(rel[u], str):
                    assert rel[u] == {0x64df480: 'malloc@GLIBC_2.2.5', 0x64df4a0: 'sdallocx',
                                      0x64df508: 'memcpy@GLIBC_2.14', 0x64df568: 'memmove@GLIBC_2.2.5'}[v]
                else:
                    print('relative', hex(rel[u]), hex(slots[v]), symbols[rel[u]][0])
                    queue.append((rel[u], slots[v]))
        print('placed', placed.hex())
        assert placed == expected and placed[:-1] != expected
        for j in range(n):
            placed[j] ^= 1
            assert placed != expected
            placed[j] ^= 1
        for j in fields:
            placed[j] ^= 8
            assert placed != expected
            placed[j] ^= 8
        diff = sum(l != r for l, r in zip(raw, expected))
        print(json.dumps(dict(start=hex(b), bytes=n, raw_diff=diff, fields=len(fields))))
        counts['bodies'] += 1
        counts['bytes'] += n
        counts['fields'] += len(fields)
        counts['raw_diff'] += diff
    assert counts['bodies'] == 24 and counts['fields'] == 109
    assert len(seen) == 27
    assert {0x141e251, 0x141e264, 0x141e280, 0x16817e0, 0x1689420,
            0x5c827a0, 0x5c9af00, 0x5c78370} <= set(seen.values())
    # Repeated references must remain bijective, including the recursive edge.
    for u, v in list(links.items()):
        try:
            bind(u, v+1)
        except AssertionError:
            continue
        raise AssertionError("accepted conflicting destination")
    print('rejected inconsistent destinations', len(links))
    print(json.dumps(counts))


for path in [source, workload, driver, root / 'duration-btree-collector/map.rs',
             root / 'duration-collector/collector.rs', root / 'duration-flat-insert/check.py',
             root / 'duration-collector/compare.py', root / 'duration-owners/replay.py']:
    print(path.relative_to(root), sha256(path.read_bytes()).hexdigest())
for tool in ('rustc', 'objdump', 'nm', 'readelf'):
    print(lines(tool, '--version')[0])
verify_calls({0x64df480: 0x6355830, 0x64df4a0: 0x635de30})
imports = {0x64df508: 'memcpy@GLIBC_2.14', 0x64df568: 'memmove@GLIBC_2.2.5'}
for line in lines('readelf', '-Wr', TARGET):
    if line.startswith(('00000000064df508 ', '00000000064df568 ')):
        print(line)
        assert 'GLOB_DAT' in line and imports.pop(int(line.split()[0], 16)) in line
assert not imports
validate(decode(0x3cc83c0), 0x387e760, [0x19f])
if __name__ == '__main__':
    blob = build()
    assert blob == build()
    print('linked ELF', sha256(blob).hexdigest())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        elf = Path(tmp) / 'libdriver.so'
        elf.write_bytes(blob)
        inspect(elf, blob)
