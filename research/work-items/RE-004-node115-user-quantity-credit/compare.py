"""RE-004 #115 static, call-bounded differential. Run from repository root."""
import hashlib
import itertools
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import x86_115 as x

HERE = Path(__file__).resolve().parent
START, END = 0x3bfac10, 0x3bfaeba
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GOT = {0x64e5130: 0x420bdc0, 0x64df770: 0x1680bd0, 0x64df9f0: 0x5c87d50,
       0x64e4ea8: 0x4524e40, 0x64e7a58: START}
# Expected compiler references in order. The addresses name hook roles only.
ROLES = [
    (4, '5outer', 0x3cd5840), (9, '5admit', 0x64e5130),
    (4, '12insert_entry', 0x3710500), (4, '10insert_mut', 0x4548730),
    (2, '5START', 0x64f01d8), (4, '5inner', 0x3cd0da0), (4, '7default', 0x3f14f20),
    (2, '.rodata.', 0x7c624d), (2, '.data.rel.ro.', 0x647dc88),
    (9, 'expect_failed', 0x64df770), (2, '5START', 0x64f01c0),
    (2, '5START', 0x64f01d8), (2, '.data.rel.ro.', 0x63fe250),
    (2, '.data.rel.ro.', 0x63fe278), (9, 'Once4call', 0x64df9f0),
    (2, '.data.rel.ro.', 0x6487460), (9, '5alert', 0x64e4ea8)]
MAP = Path('research/work-items/RE-008-node115-l1map-entry-layouts/l1map.rs')
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '-Coverflow-checks=yes', '-Copt-level=3']
COMMANDS = [FLAGS + ['--crate-type=rlib', '-Ccodegen-units=256', '-Cembed-bitcode=yes', 'probe.rs'],
            FLAGS + ['--extern', 'probe=libprobe.rlib', '-Clto=thin', '-Csave-temps=yes',
                     '-Ccodegen-units=3', 'main.rs']]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    assert sha(MAP.read_bytes()) == 'd471590169fd95e5ca39bd0d3d90a1fba691af43f099dc4123941b174d3f1684'
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        dst = root / 'credit'
        dst.mkdir()
        (root / MAP.parent.name).mkdir()
        shutil.copyfile(MAP, root / MAP.parent.name / MAP.name)
        for name in ('main.rs', 'probe.rs'):
            shutil.copyfile(HERE / name, dst / name)
        for cmd in COMMANDS:
            subprocess.run(cmd, cwd=dst, check=True)
        matches = []
        for path in sorted(dst.glob('main.probe*.o')):
            with path.open('rb') as stream:
                obj = ELFFile(stream)
                for sec in obj.iter_sections():
                    if not (sec.name.startswith('.text.') and '6credit17h' in sec.name):
                        continue
                    syms = obj.get_section_by_name('.symtab')
                    sym, = [s for s in syms.iter_symbols() if s.name == sec.name[6:]]
                    assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == sec.data_size
                    assert sym['st_value'] == 0 and obj.get_section(sym['st_shndx']).name == sec.name
                    rel = obj.get_section_by_name('.rela' + sec.name)
                    records = []
                    for r, (kind, fragment, label) in zip(rel.iter_relocations(), ROLES, strict=True):
                        s = syms.get_symbol(r['r_info_sym'])
                        name = s.name or obj.get_section(s['st_shndx']).name
                        assert fragment in name and r['r_info_type'] == kind, (fragment, name)
                        assert r['r_addend'] == (20 if label == 0x64f01d8 else -4)
                        if label == 0x7c624d:
                            assert obj.get_section(s['st_shndx']).data() == b'Out of bounds access'
                        records.append([r['r_offset'], kind, name, r['r_addend'], hex(label)])
                    matches.append((sec.data(), records))
        result, = matches
        return result


def target(image):
    assert image.exact_fde(START) == (START, END)
    rel = image.relative()
    for slot, va in GOT.items():
        assert rel[slot] == va
    bounds = {hex(a): hex(image.exact_fde(a)[1]) for a in
              [*GOT.values(), *(v for k, _, v in ROLES if k == 4)]}
    assert rel[0x64f01c0] == 0x1568de0 and rel[0x63fe268] == 0x1568980
    sites = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    base, text = image.text_bytes()
    at = text.find(b'\xff\x15')
    while at != -1:
        site = base + at
        if site + 6 + struct.unpack_from('<i', text, at+2)[0] == 0x64e7a58:
            lo, hi = image.fde(site)
            last = list(md.disasm_lite(text[lo-base:at+6], lo))[-1]
            assert last[:3] == (site, 6, 'call')
            sites[hex(site)] = [hex(lo), hex(hi), text[at:at+6].hex()]
        at = text.find(b'\xff\x15', at+1)
    assert list(sites) == ['0x2c01c41', '0x54effc3', '0x54f1593']
    loc = {hex(v): image.location(v, rel) for v in [0x647dc88, 0x63fe278, 0x6487460]}
    assert loc['0x6487460'] == ('l1/src/qtys/mod.rs', 835, 1)
    assert loc['0x647dc88'] == ('base/src/l1_map/entry.rs', 64, 17)
    assert loc['0x63fe278'] == ('library/std/src/sync/once.rs', 219, 20)
    message = image.offset(0x7c624d)
    assert image.blob[message:message+20] == b'Out of bounds access'
    rows = x.decode_range(image, START, END)
    refs = {}
    for row in rows:
        if row.op == 'call':
            refs[hex(row.va)] = hex(row.target)
        elif row.rip_at is not None:
            refs[hex(row.va)] = hex(row.next + struct.unpack_from('<i', row.data, row.rip_at)[0])
    assert list(refs.values()) == [hex(v) for _, _, v in ROLES]
    return dict(fdes=bounds, sites=sites, locations=loc, refs=refs), rows


def machine(image, obj=None, patches=None):
    m = x.Machine(image, patches)
    if obj:
        # Resolve references in decoded IR only, keeping raw code immutable.
        raw, records = obj
        refs = {p: (kind, int(role, 16)) for p, kind, _, _, role in records}
        at = START
        while at < START + len(raw):
            row = x.decode(lambda va, n: raw[va-START:va-START+n], at)
            if row.op == 'call':
                kind, row.target = refs.pop(row.next-START-4)
                assert kind == 4
            elif row.rip_at is not None:
                kind, role = refs.pop(at-START+row.rip_at)
                assert kind == (9 if row.op == 'calli' else 2)
                field = 'a' if row.op == 'calli' else 'b'
                operand = getattr(row, field)
                assert operand == ('m', None, None, 1, row.next, False)
                setattr(row, field, ('m', None, None, 1, role, False))
            m.cache[at] = row
            at = row.next
        assert not refs and at == START + len(raw)
        m.read_code = lambda *_: sys.exit('object instruction escaped extent')
    return m


BASE = x.HEAP_BASE
USER, TIME, RING, TREE, AMOUNT = [BASE+i for i in (0x800, 0x900, 0x1000, 0x2000, 0x3000)]
KEY = 0x123456789abcdef0
MAX = 2**64 - 1
ADDRESS = bytes(range(1, 21))
EMPTY = struct.pack('<4Q', 0, 8, 0, 0)


def case(m, occupied, large, idx, head, enabled, allowed, cold, old, delta, invalid):
    mem = m.memory
    mem.reset(0x4000)
    mem.put_bytes(USER, ADDRESS)
    mem.write(BASE + 0x5e0, 8, 60000 if enabled else 0)
    mem.write(BASE + 0x5e8, 8, 37)
    mem.write(AMOUNT, 8, old)
    mem.put_bytes(BASE + 0x550, struct.pack('<4Q', 8, RING, head, idx if invalid else idx+1))
    mem.statics = {**GOT, 0x64f01d8: 3 if cold else 0}
    trace = []
    selected = TREE + idx*32 if large == 1 else RING + ((idx+head) % 8)*56 + 24
    payload = (struct.pack('<3Q', TREE if large else 0, BASE + 0x550, idx)
               + ADDRESS + bytes(range(12)))

    def hook(name):
        def stub(cpu):
            trace.append(name)
            a, b, c, d, e = (cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
            cpu.regs[x.RAX] = x.POISON
            if name == 'outer':
                assert b == BASE + 0x550 and mem.bytes_at(c, 20) == ADDRESS
                mem.write(a, 8, int(occupied))
                mem.put_bytes(a+8, payload)
            elif name == 'admit':
                assert (a, b, c, d) == (BASE+0x5b0, TIME, 60000, 37)
                cpu.regs[x.RAX] = int(allowed)
            elif name == 'tree':
                assert mem.bytes_at(b, 56) == payload and mem.bytes_at(c, 32) == EMPTY
                mem.put_bytes(a, struct.pack('<3Q', TREE if large == 1 else 0, BASE+0x550, idx))
            elif name == 'ring':
                assert (a, b) == (BASE+0x550, idx)
                assert mem.bytes_at(c, 20) == ADDRESS and mem.bytes_at(c+24, 32) == EMPTY
            elif name == 'once':
                assert (a, b, d, e) == (0x64f01d8, 1, 0x63fe250, 0x63fe278)
                assert mem.read(mem.read(c, 8), 8) == 0x64f01c0
            elif name == 'inner':
                assert (b, c) == (selected, KEY)
                mem.write(a, 8, KEY)
            elif name == 'default':
                assert mem.read(a, 8) == KEY
                cpu.regs[x.RAX] = AMOUNT
            elif name == 'expect':
                assert (a, b, c) == (0x7c624d, 20, 0x647dc88)
                raise x.Panicked()
            elif name == 'alert':
                assert (a, b) == (0, 0x6487460) and mem.read(AMOUNT, 8) == old
            else:
                raise AssertionError(name)
        return stub

    m.calls = {0x3cd5840: hook('outer'), 0x3710500: hook('tree'), 0x4548730: hook('ring'),
               0x3cd0da0: hook('inner'), 0x3f14f20: hook('default')}
    m.slots = {0x420bdc0: hook('admit'), 0x1680bd0: hook('expect'),
               0x5c87d50: hook('once'), 0x4524e40: hook('alert')}
    try:
        result = m.run(START, {x.RDI: BASE, x.RSI: USER, x.RDX: KEY, x.RCX: delta, x.R8: TIME}) & 255
    except x.Panicked:
        result = 'panic'
    expected = ['outer']
    if not occupied and enabled:
        expected.append('admit')
    if not occupied and enabled and not allowed:
        status, value = 0, old
    else:
        if not occupied:
            expected.append('tree' if large else 'ring')
        if invalid:
            expected.append('expect')
            status, value = 'panic', old
        else:
            if cold:
                expected.append('once')
            expected += ['inner', 'default']
            if old+delta > MAX:
                expected.append('alert')
            status, value = 1, min(old+delta, MAX)
    actual = (trace, result, mem.read(AMOUNT, 8))
    assert actual == (expected, status, value), (actual, expected, status, value)
    return actual


def fixtures():
    for occ, large, idx, head, enable, allow, cold, (old, delta) in itertools.product(
            [0, 1], [0, 1], [0, 1, 7], [0, 7], [0, 1], [0, 1], [0, 1],
            [(0, 0), (0, MAX), (MAX, 0), (MAX-1, 1), (MAX, 1), (17, MAX), (MAX, MAX)]):
        yield occ, large, idx, head, enable, allow, cold, old, delta, False
    for bad in [False, True]:
        yield 0, 2, 3, 6, 0, 1, 1, 7, 9, bad
    for occ in [0, 1]:
        yield occ, 0, 3, 6, 0, 1, 1, 7, 9, True


def run():
    if not __debug__:
        raise RuntimeError('assertions required')
    image = x.load_image(expected=DIGEST)
    info, rows = target(image)
    obj = build()
    assert obj == build()
    raw, records = obj
    original = b''.join(r.data for r in rows)
    a, b = machine(image), machine(image, obj)
    samples = list(fixtures())
    traces = [case(a, *f) for f in samples]
    assert traces == [case(b, *f) for f in samples]
    assert a.seen == {r.va for r in rows}, [hex(r.va) for r in rows if r.va not in a.seen]
    assert b.seen == set(b.cache)
    mutations = {}
    for va, expected, replacement in [
        (0x3bfac40, 0x75, 0x74), (0x3bfac6c, 0x74, 0x75),
        (0x3bfac8c, 0x84, 0x85), (0x3bfad4f, 0x38, 0x30),
        (0x3bfad30, 0x83, 0x87), (0x3bfade9, 0x75, 0x74),
        (0x3bfae0b, 0x82, 0x83), (0x3bfaeaf, 0xff, 0xfe)]:
        assert original[va-START] == expected, hex(va)
        mutant = machine(image, patches={va: replacement})
        for i, f in enumerate(samples):
            try:
                case(mutant, *f)
            except (AssertionError, x.Halt) as exc:
                mutations[hex(va)] = [expected, replacement, i, type(exc).__name__]
                break
        else:
            raise AssertionError(hex(va))
    info.update(digest=DIGEST, target=original.hex(), compiler=raw.hex(),
                relocations=records, commands=COMMANDS, mutations=mutations,
                versions=[sys.version.split()[0], capstone.__version__, elftools.__version__,
                          subprocess.check_output(FLAGS[:2]+['--version'], text=True).strip()],
                metrics=dict(sizes=[len(original), len(raw)], hashes=[sha(original), sha(raw)],
                             instructions=[len(a.seen), len(b.seen)], cases=len(samples),
                             unique_call_sequences=len({tuple(t[0]) for t in traces}),
                             traces_sha256=sha(json.dumps(traces).encode()),
                             equal_positions=sum(i == j for i, j in zip(original, raw))))
    report = json.dumps(info, sort_keys=True, indent=2) + '\n'
    path = HERE / 'comparison.json'
    if sys.argv[1:] == ['--save']:
        path.write_text(report, encoding="utf-8")
    else:
        assert not sys.argv[1:] and path.read_text(encoding="utf-8") == report
    print('RE-004 #115', DIGEST, '0x3bfac10')
    print('two fresh compiler bodies and relocations agree')
    print(json.dumps(info['metrics'], sort_keys=True))
    print(len(mutations), 'mutations detected, no window')


if __name__ == '__main__':
    run()
