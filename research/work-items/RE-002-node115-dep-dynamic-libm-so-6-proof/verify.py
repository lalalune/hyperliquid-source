"""Static EMA exp-interface proof. Run via bash replay.sh from repository root."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x5a72580
ROOT = Path('research/work-items')
SIGN = 1 << 63
UNIT = 1 << 52
INF = 2047 * UNIT
MASK = 2 * SIGN - 1
ONE = struct.pack('<d', 1.)
NEG = struct.pack('<QQ', SIGN, SIGN)
MSG = b'assertion failed: decay <= 1.'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(body, base):
    code = {i.address: i for i in md.disasm(body, base)}
    assert sum(i.size for i in code.values()) == len(body)
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in code
    return code


def rip(i):
    assert i.reg_name(i.operands[-1].mem.base) == 'rip'
    return i.address + i.size + i.disp


def read_va(elf, va, size):
    off, = elf.address_offsets(va, size)
    elf.stream.seek(off)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def bindings(elf):
    facts = json.loads((ROOT / 'RE-002-build-provenance/provenance-115.json').read_text())
    needed = [t.needed for t in elf.get_section_by_name('.dynamic').iter_tags('DT_NEEDED')]
    assert needed == next(f['value'] for f in facts['facts'] if f['key'] == 'dynamic.needed')
    assert needed.count('libm.so.6') == 1
    inv = json.loads((ROOT / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    assert inv['target']['sha256'] == SHA
    assert [r['version_in_path'] for r in inv['vendored'] if r['crate'] == 'chrono'] == [None]
    versions = {a['vna_other']: a.name
                for lib, aux in elf.get_section_by_name('.gnu.version_r').iter_versions()
                if lib.name == 'libm.so.6' for a in aux}
    vs = elf.get_section_by_name('.gnu.version')
    imports = {}
    for n, sym in enumerate(elf.get_section_by_name('.dynsym').iter_symbols()):
        v = vs.get_symbol(n)['ndx']
        if v in versions:
            assert sym['st_shndx'] == 'SHN_UNDEF' and sym['st_info']['type'] == 'STT_FUNC'
            imports[n] = (sym.name, versions[v])
    assert len(imports) == 5
    assert dict(imports.values()) == dict(exp='GLIBC_2.29', pow='GLIBC_2.29',
                                         log='GLIBC_2.29', log2='GLIBC_2.29',
                                         llround='GLIBC_2.2.5')
    # Inspect every writer to the selected call slots, including RELATIVE.
    slots = {rip(i) for i in target.values() if i.mnemonic == 'call'}
    writers = {}
    rows = []
    for name in ('.rela.dyn', '.rela.plt'):
        sec = elf.get_section_by_name(name)
        assert sec['sh_entsize'] == 24
        for va, info, add in struct.iter_unpack('<QQq', sec.data()):
            n, kind = info >> 32, info & 0xffffffff
            if n in imports:
                assert kind in (6, 7) and add == 0
                symbol, version = imports[n]
                rows.append((symbol, kind))
                print('libm.so.6', n, symbol, version, name,
                      {6: 'GLOB_DAT', 7: 'JUMP_SLOT'}[kind], hex(va))
            if va in slots:
                assert va not in writers
                writers[va] = (kind, imports.get(n) if n else None, add)
    assert sorted(rows) == sorted([(s, 7) for s, _ in imports.values()] + [('pow', 6), ('exp', 6)])
    assert set(writers) == slots
    return writers


def object_fields(obj, sec):
    rel = obj.get_section_by_name('.rela' + sec.name)
    syms = obj.get_section(rel['sh_link'])
    fields = {}
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        offset, kind = r['r_offset'], r['r_info_type']
        assert kind in (2, 9) and r['r_addend'] == -4
        data = b''
        if kind == 2:
            section = obj.get_section(sym['st_shndx'])
            data = section.data()[sym['st_value']:]
        name = sym.name or obj.get_section(sym['st_shndx']).name
        fields[offset] = (kind, name, data)
        print('obj', hex(offset), {2: 'PC32', 9: 'GOTPCREL'}[kind], name, -4)
    return fields


def compare_calls(code, fields, writers, windows, *, report=True):
    calls = [i for i in code.values() if i.mnemonic == 'call']
    peers = [i for i in target.values() if i.mnemonic == 'call']
    names = ['overflowing_add_signed', 'add_days', 'signed_duration_since', 'exp', 'fma', 'panic']
    assert len(calls) == len(peers) == len(names)
    for i, j, name in zip(calls, peers, names):
        assert rip(i) == i.address + i.size
        kind, sym, _ = fields[i.address + i.disp_offset]
        assert kind == 9 and name in sym
        slot = rip(j)
        typ, imported, va = writers[slot]
        if name == 'exp':
            assert sym == name and (typ, imported, va) == (6, ('exp', 'GLIBC_2.29'), 0)
            dest = 'exp@GLIBC_2.29'
        else:
            assert typ == 8 and imported is None
            w = windows[va]
            assert name in w['label']
            assert hashlib.sha256(read_va(node, va, w['bytes'])).hexdigest() == w['target_body_sha256']
            dest = w['id']
        if report:
            print(name, hex(i.address), hex(j.address), hex(slot), dest)


def check_data(i, expected, fields):
    addr = rip(i)
    if fields is None:
        data = read_va(node, addr, len(expected))
    else:
        kind, _, data = fields[i.address + i.disp_offset]
        assert kind == 2
    assert data.startswith(expected)


def factor(code, fields, q, ordered_le):
    """Follow decoded branches with a symbolic exp return E and concrete quotient bits."""
    native = fields is None
    mag, bucket, low, bound = ('r15', 'r13', 'r13d', 'rax') if native else ('rax', 'rcx', 'ecx', 'rcx')
    pc = 0x5a72777 if native else 0x1cd
    update = 0x5a727fd if native else 0x252
    panic = 0x5a728b5 if native else 0x306
    regs = {'xmm0': 'q'}
    trace = []
    called = False
    # The only integer tests admitted are sign, exponent class, unsigned
    # predecessor vs largest subnormal, and magnitude zero.
    for _ in range(50):
        if pc in (update, panic):
            assert called and set(tests) == {'sign', 'bucket', 'pred', 'zero', 'le'}
            return regs['xmm0'], pc == update, tuple(trace)
        i = code[pc]
        pc += i.size
        m, op = i.mnemonic, i.op_str
        if m == 'divsd':
            assert op == 'xmm0, qword ptr [r14 + 0x10]'
            tests = []
        elif m == 'movq':
            assert op == 'r12, xmm0' and regs['xmm0'] == 'q'
            regs['r12'] = q
        elif m == 'movabs':
            dst = op.split(',')[0]
            val = i.operands[1].imm & MASK
            assert (dst, val) in [(mag, SIGN-1), (bucket, (-UNIT) & MASK), (bound, UNIT-1)]
            regs[dst] = val
        elif m == 'and':
            assert op == f'{mag}, r12'
            regs[mag] &= regs['r12']
        elif m == 'add':
            assert op == f'{bucket}, {mag}'
            regs[bucket] = (regs[bucket] + regs[mag]) & MASK
        elif m == 'shr':
            assert op == f'{bucket}, 0x35'
            regs[bucket] >>= 53
        elif m == 'xorpd':
            assert op.startswith('xmm0, xmmword ptr') and regs['xmm0'] == 'q'
            check_data(i, NEG, fields)
            regs['xmm0'] = '-q'
        elif m == 'call':
            assert not called and regs['xmm0'] == '-q'
            assert i.address == (0x5a727a8 if native else 0x1e0)
            called = True
            regs = {k: v for k, v in regs.items() if k in ('r12', 'r13', 'r15')}
            regs['xmm0'] = 'E'
        elif m == 'movsd':
            assert op.startswith('xmm2, qword ptr')
            check_data(i, ONE, fields)
            regs['xmm2'] = '1'
        elif m == 'movapd':
            dst, src = op.split(', ')
            regs[dst] = regs[src]
        elif m == 'dec':
            assert op == 'r12'
            regs['r12'] = (regs['r12'] - 1) & MASK
        elif m in ('test', 'cmp', 'ucomisd'):
            if m == 'test' and op == 'r12, r12':
                assert regs['r12'] == q
                tag, branch = 'sign', {'jns': q < SIGN}
            elif m == 'cmp' and op == f'{low}, 0x3ff':
                assert regs[bucket] == (((q % SIGN) - UNIT) & MASK) >> 53
                tag, branch = 'bucket', {'jb': regs[bucket] < 1023, 'jae': regs[bucket] >= 1023}
            elif m == 'cmp' and op == f'r12, {bound}':
                assert regs['r12'] == (q - 1) & MASK and regs[bound] == UNIT - 1
                tag, branch = 'pred', {'jb': regs['r12'] < UNIT-1, 'jae': regs['r12'] >= UNIT-1}
            elif m == 'test' and op == f'{mag}, {mag}':
                assert regs[mag] == q % SIGN
                tag, branch = 'zero', {'je': regs[mag] == 0, 'jne': regs[mag] != 0}
            else:
                assert m == 'ucomisd' and op == 'xmm2, xmm0' and regs['xmm2'] == '1'
                ok = regs['xmm0'] == '1' or ordered_le
                tag, branch = 'le', {'jb': not ok, 'jae': ok}
            j = code[pc]
            taken = branch[j.mnemonic]
            tests.append(tag)
            trace.append((j.address, taken))
            pc = j.operands[0].imm if taken else j.address + j.size
        else:
            raise ValueError((hex(i.address), m, op))
    raise ValueError('no exit')


def prove(code, fields):
    # Maximal common partition of sign, zero, normal bucket and pred < UNIT-1.
    cuts = [0, 1, UNIT, INF, SIGN, SIGN+1, SIGN+UNIT, SIGN+INF, MASK+1]
    outcomes = []
    paths = set()
    for lo, end in zip(cuts, cuts[1:]):
        use = lo < INF or lo == SIGN
        for ok in (False, True):
            first = factor(code, fields, lo, ok)
            assert first == factor(code, fields, end-1, ok)
            assert first[:2] == ('E' if use else '1', ok or not use)
            paths.add(first[2])
        outcomes.append((lo, end-1, first[0]))
    assert len(paths) == 11
    print('selector', 'object' if fields else 'target', 'distinct paths', len(paths))
    return outcomes


def rejects(label, fn):
    try:
        fn()
    except AssertionError:
        print('rejected', label)
        return
    raise ValueError(label)


if __name__ == '__main__':
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit('require assertions and exactly one replay object')
    print('capstone', cs.__version__, 'pyelftools', elftools.__version__)
    path = Path('artifacts/node/115/hl-node')
    with path.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == SHA
    node = ELFFile(path.open('rb'))
    print('node115', SHA)
    # Decode the actual pcrel sdata4 FDE and check CIE zR encoding.
    fde = 0xfc4cd0
    length, back, disp, span = struct.unpack('<IIiI', read_va(node, fde, 16))
    cie = fde + 4 - back
    assert cie == 0xca6ed8 and length == 76
    print('CIE', hex(cie), read_va(node, cie, 20).hex())
    assert read_va(node, cie+8, 9) == bytes.fromhex('017a5200017810011b')
    assert fde + 8 + disp == BASE and span == 846
    body = read_va(node, BASE, span)
    target = decode(body, BASE)
    print('FDE', hex(fde), hex(BASE), span, len(target), hashlib.sha256(body).hexdigest())
    for va in (0x514fa60, 0x514ff68, 0x57d51a8, 0x57d532f):
        i = next(md.disasm(read_va(node, va, 6), va))
        assert i.mnemonic == 'call' and i.operands[0].imm == BASE
        print('xref', hex(va), i.bytes.hex())
    writers = bindings(node)
    windows = {w['start']: w for w in json.loads(Path('research/catalogue/byte-coverage.json').read_text())['windows']}
    obj = ELFFile(open(sys.argv[1], 'rb'))
    sec, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and 'TimedEma7observe' in s.name]
    data = sec.data()
    code = decode(data, 0)
    print('object', sec.name, len(data), len(code), data.hex())
    print('same-offset equal', sum(a == b for a, b in zip(data, body)), 'of', min(span, len(data)),
          'unpaired', span - len(data))
    # Compare the two selector fragments separately from the interleaved
    # success epilogue. No relocation normalization or instruction edits.
    for a, b, x, y in [(0x5a72777, 0x5a727fd, 0x1cd, 0x252),
                       (0x5a7286b, 0x5a728b5, 0x2bd, 0x306)]:
        native, built = body[a-BASE:b-BASE], data[x:y]
        diffs = [n for n, (u, v) in enumerate(zip(native, built)) if u != v]
        print('fragment', hex(a), len(native), hex(x), len(built), 'raw unequal offsets',
              ','.join(map(str, diffs)), 'unpaired', abs(len(native)-len(built)))
    fields = object_fields(obj, sec)
    compare_calls(code, fields, writers, windows)
    for insns, addr, refs in [(target, 0x5a728b5, None), (code, 0x306, fields)]:
        check_data(insns[addr], MSG, refs)
    print('assertion', MSG.decode())
    result = prove(target, None)
    assert result == prove(code, fields)
    for lo, hi, factor_name in result:
        print(f'{lo:016x}..{hi:016x}', factor_name, 'guard E<=1' if factor_name == 'E' else 'pass')
    bad = writers.copy()
    bad[rip(target[0x5a727a8])] = (7, ('exp', 'GLIBC_2.29'), 0)
    rejects('exp writer changed to JUMP_SLOT', lambda: compare_calls(code, fields, bad, windows, report=False))
    damaged = fields.copy()
    kind, sym, raw = damaged[0x1dc]
    damaged[0x1dc] = (kind, sym, bytes(8) + raw[8:])
    rejects('object sign literal low lane cleared', lambda: prove(code, damaged))
    rejects('truncated FDE body', lambda: decode(body[:-1], BASE))
