"""RE-008 (staking): rebuild the second TokenDelegate handler 0x55f4020 of node 115 and compare its full FDE.

Repo-relative and offline: compiles delegate.rs twice with rustc 1.95.0 (sysroot only), compares the
function with the target bytes outside relocation fields, binds every relocation field to its target
destination (and GOT slots to their relative-relocation pointees), and builds two negative controls.
Usage: python3 -B verify.py [--write | --check]. The captured binary is only read, never executed.
"""
import hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
TARGET = Path('artifacts/node/115/hl-node')
TSHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x55f4020, 0x55f439d
SYMBOL = 'token_delegate_event'
BASE = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=lib', '--crate-name=token_low',
        '-Copt-level=3', '-Coverflow-checks=yes', '-Crelocation-model=pie']
FLAGS = BASE + ['-Cllvm-args=-disable-branch-fold']
EXPECT = [
    ('Drop$GT$4drop', 0x5630000, None),
    ('ledger', 0x64e7e70, 0x3c34fd0),
    ('registration', 0x64e7e78, 0x3c3a0b0),
    ('exempt', 0x64e7e80, 0x46f40b0),
    ('6lookup', 0x51d19b0, None),
    ('.LCPI', 0x459058, None),
    ('deadline', 0x64e7e88, 0x3d66200),
    ('record', 0x64ebc48, 0x51fc5d0),
]
FLAG_LINE = '    let undelegate = (kind != 0) as u8 != 0;'
CONTROLS = [
    ('branch folding left on (no -disable-branch-fold)', BASE, None),
    ('flag written as a plain comparison', FLAGS, (FLAG_LINE, '    let undelegate = kind != 0;')),
]


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(c, m):
    if not c:
        raise SystemExit('FAIL: ' + m)


def load_target():
    blob = TARGET.read_bytes()
    need(hashlib.sha256(blob).hexdigest() == TSHA, 'target sha256')
    e = ELFFile(open(TARGET, 'rb'))
    t = e.get_section_by_name('.text')
    o = t['sh_offset'] + START - t['sh_addr']
    rel = {}
    for s in e.iter_sections():
        if isinstance(s, RelocationSection) and s.name == '.rela.dyn':
            for r in s.iter_relocations():
                if r['r_info_type'] == 8:
                    rel[r['r_offset']] = r['r_addend']
    def read(va, n):
        for s in e.iter_sections():
            a = s['sh_addr']
            if s['sh_type'] == 'SHT_PROGBITS' and a <= va < a + s['sh_size']:
                return blob[s['sh_offset'] + va - a:s['sh_offset'] + va - a + n]
        raise SystemExit('FAIL: unmapped %#x' % va)
    return blob[o:o + END - START], rel, read


def callers():
    import re
    e = ELFFile(open(TARGET, 'rb'))
    t = e.get_section_by_name('.text')
    data, base = t.data(), t['sh_addr']
    out = []
    for m in re.finditer(rb'\xe8', data):
        i = m.start()
        if i + 5 <= len(data) and base + i + 5 + struct.unpack_from('<i', data, i + 1)[0] == START:
            out.append(base + i)
    return out


def build(src, flags, out):
    obj = out / 'delegate.o'
    subprocess.run(flags + ['--emit=obj', str(src), '-o', str(obj)], check=True, capture_output=True)
    e = ELFFile(open(obj, 'rb'))
    secs = list(e.iter_sections())
    syms = list(e.get_section_by_name('.symtab').iter_symbols())
    f, = [s for s in syms if s.name == SYMBOL and s['st_info']['type'] == 'STT_FUNC']
    code = secs[f['st_shndx']].data()[f['st_value']:f['st_value'] + f['st_size']]
    rel, lits = [], {}
    for rs in secs:
        if isinstance(rs, RelocationSection) and rs['sh_info'] == f['st_shndx']:
            for r in rs.iter_relocations():
                sym = syms[r['r_info_sym']]
                name = sym.name or secs[sym['st_shndx']].name
                if name.startswith('.LCPI'):
                    lits[name] = secs[sym['st_shndx']].data()[sym['st_value']:sym['st_value'] + 8]
                rel.append(dict(offset=r['r_offset'] - f['st_value'], width=4, type=r['r_info_type'],
                                addend=r['r_addend'], symbol=name))
    return bytes(code), sorted(rel, key=lambda r: r['offset']), lits


def compare(code, rel, tg):
    mask = {r['offset'] + k for r in rel for k in range(4)}
    raw = sum(a == b for a, b in zip(code, tg))
    diff = [i for i in range(min(len(code), len(tg))) if i not in mask and code[i] != tg[i]]
    return raw, diff


def check():
    rec, = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)['records']
    tg, _, _ = load_target()
    code = (HERE / 'bodies.bin').read_bytes()[rec['source_offset']:rec['source_offset'] + len(tg)]
    need(hashlib.sha256(code).hexdigest() == rec['source_body_sha256'], 'body digest')
    need(hashlib.sha256(tg).hexdigest() == rec['target_body_sha256'], 'target body digest')
    raw, diff = compare(code, rec['relocations'], tg)
    need(not diff and raw == rec['raw_equal'], 'differs outside relocations')
    for r in rec['relocations']:
        o = r['offset']
        need(START + o + 4 + struct.unpack('<i', tg[o:o + 4])[0] == r['target'], 'relocation destination')
    print('PASS committed body', SYMBOL, hex(START), len(code), 'B, raw-equal', raw, 'non-relocation diffs 0,',
          len(rec['relocations']), 'destinations bound')


def main():
    if '--check' in sys.argv:
        return check()
    write = '--write' in sys.argv
    print('target', TSHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    tg, got, read = load_target()
    print('target FDE', hex(START), hex(END), len(tg), 'B, sha256', hashlib.sha256(tg).hexdigest())
    print('direct E8 callers:', ' '.join(hex(c) for c in callers()))
    src = HERE / 'delegate.rs'
    text = src.read_text()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        print('build', ' '.join(FLAGS), '--emit=obj delegate.rs, twice')
        builds = []
        for n in ('one', 'two'):
            (root / n).mkdir()
            builds.append(build(src, FLAGS, root / n))
        need(builds[0] == builds[1], 'two builds differ')
        code, rel, lits = builds[0]
        raw, diff = compare(code, rel, tg)
        print(SYMBOL, len(code), 'B, target', len(tg), 'B, raw-equal', raw, 'relocation fields', len(rel),
              'non-relocation diffs', len(diff))
        need(len(code) == len(tg) and not diff, 'does not match outside relocations')
        dest = {}
        for r in rel:
            o = r['offset']
            d = START + o + 4 + struct.unpack('<i', tg[o:o + 4])[0]
            hit = [x for x in EXPECT if x[0] in r['symbol']]
            need(len(hit) == 1, 'unexpected relocation symbol ' + r['symbol'])
            key, want, pointee = hit[0]
            need(d == want, '%s -> %#x, expected %#x' % (key, d, want))
            extra = ''
            if pointee is not None:
                need(got.get(d) == pointee, 'GOT slot %#x does not point to %#x' % (d, pointee))
                extra = ' (GOT slot, R_X86_64_RELATIVE -> %#x)' % pointee
            if key == '.LCPI':
                need(read(d, 8) == lits[r['symbol']], 'literal bytes')
                extra = ' (8 literal bytes equal: %s = %r)' % (lits[r['symbol']].hex(), struct.unpack('<d', lits[r['symbol']])[0])
            print('  reloc +%#05x type %2d %-60s -> %#x%s' % (o, r['type'], r['symbol'][:60], d, extra))
            dest[r['offset']] = d
        need({x[0] for x in EXPECT} == {[x for x in EXPECT if x[0] in r['symbol']][0][0] for r in rel}, 'missing callee')
        for label, flags, edit in CONTROLS:
            csrc = src
            if edit:
                need(text.count(edit[0]) == 1, 'control anchor')
                csrc = root / 'control.rs'
                csrc.write_text(text.replace(*edit))
            d = root / ('c%d' % CONTROLS.index((label, flags, edit)))
            d.mkdir()
            ccode, crel, _ = build(csrc, flags, d)
            craw, cdiff = compare(ccode, crel, tg)
            print('  control (%s): %d B, non-relocation diffs %d' % (label, len(ccode), len(cdiff)))
            need(len(ccode) != len(tg) or cdiff, 'control unexpectedly matches')
    record = dict(id='node115-staking-token-delegate-event-55f4020', start=START, end=END, symbol=SYMBOL,
                  source_offset=0, source_body_sha256=hashlib.sha256(code).hexdigest(),
                  target_body_sha256=hashlib.sha256(tg).hexdigest(), raw_equal=raw, non_relocation_diffs=0,
                  relocations=[{k: r[k] for k in ('offset', 'width', 'type', 'addend')} | {'target': dest[r['offset']]} for r in rel])
    rec = dict(target_sha256=TSHA, compiler='rustc 1.95.0', flags=FLAGS, records=[record])
    blobs = {'bodies.bin': code, 'records.json': (json.dumps(rec, indent=1) + '\n').encode()}
    for name, b in blobs.items():
        if write:
            (HERE / name).write_bytes(b)
        need((HERE / name).read_bytes() == b, name + ' drift')
    print('PASS 1 window,', len(code), 'B')


if __name__ == '__main__':
    main()
