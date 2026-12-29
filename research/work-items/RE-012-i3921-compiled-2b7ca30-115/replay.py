"""MIT. Offline rustc object comparison. Arguments: repository root, baseline|signed|new."""
import hashlib
import os
from pathlib import Path
from struct import iter_unpack, unpack
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path(sys.argv[1]).resolve()
H = BASE / 'research/work-items/RE-015-i3921-functions-r4a-115/harness'
MODE = sys.argv[2]
if not __debug__:
    raise RuntimeError('checks require assertions')
assert MODE in ('baseline', 'signed', 'new')
NODE = BASE / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
with NODE.open('rb') as f:
    assert hashlib.file_digest(f, 'sha256').hexdigest() == SHA
print(MODE, SHA)
stream = NODE.open('rb')
elf = ELFFile(stream)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    return stream.read(size)


def body(va, size):
    # #115 header has signed data-relative search pairs, FDE PC is pcrel.
    hdr = elf.get_section_by_name('.eh_frame_hdr')['sh_addr']
    enc, _, hi = unpack('<4sII', read(hdr, 12))
    assert enc == bytes.fromhex('011b033b')
    lo = 0
    while lo < hi:
        mid = (lo + hi) // 2
        pc, off = unpack('<ii', read(hdr + 12 + mid * 8, 8))
        if hdr + pc < va:
            lo = mid + 1
        elif hdr + pc > va:
            hi = mid
        else:
            addr = hdr + off
            length, cie, delta, span = unpack('<IIiI', read(addr, 16))
            assert length >= 12 and cie and addr + 8 + delta == va and span == size
            print('FDE', hex(addr), hex(va), size)
            return read(va, size)
    raise ValueError(hex(va))


def rel32(data, va, at):
    return va + at + 4 + int.from_bytes(data[at:at+4], 'little', signed=True)


slots = {}
for slot, info, val in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if slot in (0x648c5f8, 0x648c610, 0x64df6a0, 0x64e28a0, 0x64df6f0,
                0x648b990, 0x64e77b8, 0x64e5b20):
        assert info == 8 and slot not in slots
        slots[slot] = val
print('RELATIVE', [(hex(k), hex(v)) for k, v in sorted(slots.items())])


def build():
    # Use the MIT r4a reader and just its reachable declarations plus
    # the original secondary callers. Ledger ends after the accessed vector.
    def part(p, a, b):
        s = (H / p).read_text(encoding="utf-8")
        return s[s.index(a):s.index(b, s.index(a))]

    lib = 'sampler/src/lib.rs'
    u = 'sampler/src/user.rs'
    error = part(lib, '#[repr(u16)]', '/// Two forms')
    d = (H / 'src/defaults.rs').read_text(encoding="utf-8")
    if MODE == 'new':
        error = error.split('impl std::fmt::Debug')[0] + (HERE / 'format.rs').read_text(encoding="utf-8")
        error = error.replace('NoAnnotationStore', 'InvalidPerpDex')
        d = d.replace('NoAnnotationStore', 'InvalidPerpDex')
    s = (error + part(lib, '/// Perp asset of a coin name, with', 'pub mod outcome')
         + 'pub mod user {use super::ActionError; use std::hint::black_box;\n'
         + part(u, '/// 20-byte', '    pub b:') + '}\n#[inline(never)]\n'
         + part(u, 'pub fn get_by_name', '/// Further users')
         + part(u, '#[inline]\npub fn zero', 'impl Ledger') + '}')
    a = ('use sampler::{ActionError,user::*}; use defaults::*; use std::hint::black_box;\n'
         + part('src/user.rs', '#[inline(never)]\npub fn answer', '/// Further owners')
         + part('src/user.rs', '/// Further users of the char', '\n}') + '\n}')
    if MODE != 'baseline':
        s = s.replace('tier: Option<u64>', 'balance: Option<i64>').replace('user, tier', 'user, balance')
        d = d.replace('-> u64', '-> i64').replace('tier', 'balance')
        a = a.replace('-> u64', '-> i64').replace('tier', 'balance')
    Path('sampler.rs').write_text(s, encoding="utf-8")
    Path('reader.rs').write_text('mod defaults {\n' + d + '}\n' + a, encoding="utf-8")
    cmd = 'rustup run 1.95.0 rustc --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Csymbol-mangling-version=v0'.split()
    subprocess.run(cmd + ['-V'], check=True)
    subprocess.run(cmd + ['--edition=2021', '--crate-type=rlib', 'sampler.rs'], check=True)
    subprocess.run(cmd + ['--edition=2024', '--crate-type=lib', '--extern',
                          'sampler=libsampler.rlib', '--emit=obj', 'reader.rs'], check=True)
    subprocess.run(['ar', 'x', 'libsampler.rlib'], check=True)


def one(it):
    value, = it
    return value


def section(name):
    return one((obj, sec) for obj in objects for sec in obj.iter_sections()
               if sec.name == name)


def reloc(obj, sec):
    rs = obj.get_section_by_name('.rela' + sec.name)
    if rs is None:
        return {}
    sym = obj.get_section(rs['sh_link'])
    out = {}
    for r in rs.iter_relocations():
        s = sym.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        assert r['r_offset'] not in out
        out[r['r_offset']] = (r['r_info_type'], name, r['r_addend'])
    return out


def defined(name):
    return one((obj, obj.get_section(s['st_shndx'])) for obj in objects
               for s in obj.get_section_by_name('.symtab').iter_symbols()
               if s.name == name and isinstance(s['st_shndx'], int) and s['st_value'] == 0)


def compare(pair, va, target):
    obj, sec = pair
    b = sec.data()
    print(hex(va), 'target', target.hex(), 'object', b.hex())
    rr = reloc(obj, sec)
    print('RELA', rr)
    mask = set()
    for i, (kind, _, _) in rr.items():
        assert kind in (2, 4, 9) and b[i:i+4] == bytes(4)
        mask.update(range(i, i+4))
    assert len(mask) == 4 * len(rr)
    if len(b) != len(target):
        print('length mismatch', len(b), len(target))
        return None
    diff = {i for i in range(len(b)) if b[i] != target[i]}
    fixed = sorted(diff - mask)
    print('raw', len(b)-len(diff), '/', len(b), 'fixed', len(b)-len(mask)-len(fixed),
          '/', len(b)-len(mask), 'fixed differences', fixed)
    return fixed


def check_reader():
    va = 0x2b7ca30
    t = body(va, 893)
    pair = one((o, s) for o in objects for s in o.iter_sections()
               if s.name.startswith('.text.') and s.name.endswith('6answer'))
    b = pair[1].data()
    rr = reloc(*pair)
    fixed = compare(pair, va, t)
    assert fixed == [250, 253, 257, 271, 278, 675, *range(685, 696)]
    assert len(rr) == 23 and len(list(cs.disasm(b, va))) == 170
    for data in (t, b):
        for ins in cs.disasm(data, va):
            if any(ins.address-va <= i < ins.address-va+ins.size for i in fixed):
                print(hex(ins.address), ins.mnemonic, ins.op_str)
    assert rel32(t, va, 0x2a9) == 0x2c65980
    assert ('tier' if MODE == 'baseline' else 'balance') in rr[0x2a9][1]
    assert 'describe' in rr[0x2c5][1] and slots[rel32(t, va, 0x2c5)] == 0x2ed5b30
    assert slots[0x64e5b20] == 0x447fe90
    for addr, length in [(0x2b7ccd3,38), (0x2ed5b52,16), (0x2ed5d76,52),
                         (0x2ef3f5b,36), (0x44802a8,8), (0x4480338,25), (0x4480cd2,47)]:
        for ins in cs.disasm(read(addr, length), addr):
            print(hex(ins.address), ins.mnemonic, ins.op_str)
    assert rel32(read(0x2ef3f79, 6), 0x2ef3f79, 2) == 0x64e5b20
    assert rel32(t, va, 0x33f) == 0x648c5f8
    assert slots[rel32(t, va, 0x359)] == 0x1680c30 and 'unwrap_failed' in rr[0x359][1]
    assert rel32(t, va, 0x346) == 0x648b990
    size, line, column = unpack('<QII', read(0x648b998, 16))
    print('location', read(slots[0x648b990], size), line, column)
    assert t[0x333:0x335] == b[0x333:0x335] == bytes.fromhex('5601')
    vt = defined(rr[0x33f][1])
    vr = reloc(*vt)
    print('vtable', vt[1].data().hex(), vr)
    assert len(vt[1].data()) == 32 and set(vr) == {0, 24}
    assert vt[1].data()[8:24] == read(0x648c600, 16)
    assert vr[0] == (1, rr[0x131][1], 0) and rr[0x131] == rr[0x36b]
    assert slots[0x648c5f8] == rel32(t, va, 0x131) == rel32(t, va, 0x36b) == 0x44e0810
    assert vr[24][0::2] == (1, 0) and 'Debug3fmt' in vr[24][1]
    return defined(vr[24][1])


def check_format(debug):
    va = slots[0x648c610]
    assert va == 0x46ef6d0
    t = body(va, 58)
    fixed = compare(debug, va, t)
    if MODE != 'new':
        assert fixed is None and len(debug[1].data()) == 50
        return
    assert fixed == []
    rr = reloc(*debug)
    assert [(i,k,a) for i,(k,_,a) in rr.items()] == [(19,2,-4),(38,2,-4),(49,9,-4)]
    assert 'fmt5write' in rr[49][1] and slots[rel32(t, va, 49)] == 0x1680500
    assert defined(rr[38][1])[1].data() == read(rel32(t, va, 38), 2)
    ref = section(rr[19][1])
    at = rel32(t, va, 19)
    assert at == 0x46dd810
    u = body(at, 9)
    assert compare(ref, at, u) == []
    link = reloc(*ref)
    assert list(link) == [5] and link[5][0::2] == (9,-4)
    assert 'Display3fmt' in link[5][1]
    display = defined(link[5][1])
    dest = slots[rel32(u, at, 5)]
    assert dest == 0x46ef710
    dispatch = body(dest, 14879)
    table = rel32(dispatch, dest, 10)
    assert table == 0x7d8c1c
    arm = table + unpack('<i', read(table + 4 * 0x156, 4))[0]
    assert arm == 0x46f0d64
    code = read(arm, 29)
    text = read(rel32(code, arm, 14), unpack('<I', code[19:23])[0])
    print('dispatch', dispatch[:23].hex(), 'arm', code.hex(), text)
    print('partial Display', display[1].data().hex(), reloc(*display))
    assert display[1].data()[3:5] == bytes.fromhex('5601')
    assert arm + len(code) <= dest + len(dispatch)
    assert text == defined(reloc(*display)[10][1])[1].data() == b'Invalid perp DEX'


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    build()
    objects = [ELFFile(p.open('rb')) for p in sorted(Path('.').glob('*.o'))]
    debug = check_reader()
    check_format(debug)
    if MODE == 'new':
        # Test the same checks with in-memory corruptions after validating the original.
        import contextlib
        import io
        original = read
        for label, address in [('row tag', 0x2b7cd63), ('vtable size', 0x648c600),
                               ('Debug opcode', 0x46ef6d0), ('reference displacement', 0x46dd815),
                               ('arm offset', 0x7d8c1c + 4 * 0x156), ('message', 0x4558a0)]:
            def read(va, size):
                data = bytearray(original(va, size))
                if va <= address < va + size:
                    data[address - va] ^= 1
                return bytes(data)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    check_format(check_reader())
            except (AssertionError, KeyError):
                print('rejected', label, hex(address))
            else:
                raise ValueError('accepted ' + label)
            finally:
                read = original
    os.chdir(HERE)
