"""Rebuild the node #115 end-of-block history record (0x5a03fa0, 0x5a046f0) and compare it with the captured binary.

The captured binary is read as data and never run. Usage from the repository root:
    python3 -B research/work-items/RE-009-node115-abci-end-block-history/record.py [--write]
--write regenerates bodies.bin and compiled.json. Objects go to ignored work/abci-end-block-history.
"""
import collections, hashlib, json, shutil, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WORK = ROOT / 'work/abci-end-block-history'
BASE = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings',
        '-Ccodegen-units=16', '-Clto=thin']
DEVICE = ['-Cllvm-args=-import-instr-limit=60']
D = chr(36)
TOKEN = 'History' + D + 'LT' + D + 'D' + D + 'GT' + D + '6record'
TARGETS = {'Raw': (0x5A03FA0, 1868), 'Linked': (0x5A046F0, 1868)}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
NL = chr(10)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target(va, n):
    with open(BIN, 'rb') as f:
        text = ELFFile(f).get_section_by_name('.text')
        f.seek(text['sh_offset'] + va - text['sh_addr'])
        return f.read(n)


def build(out, flags):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run([*BASE, *flags, '--emit=obj', '--out-dir', str(out), str(HERE / 'probe/hist.rs')], cwd=ROOT, check=True)
    found = {}
    for path in sorted(out.glob('*.o')):
        elf = ELFFile(open(path, 'rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or TOKEN not in sym.name or not sym['st_size']:
                continue
            sec = elf.get_section(sym['st_shndx'])
            lo = sym['st_value']
            body = sec.data()[lo:lo + sym['st_size']]
            rela = elf.get_section_by_name('.rela' + sec.name)
            names = elf.get_section(rela['sh_link'])
            rel = [{'offset': r['r_offset'] - lo, 'width': 4, 'kind': r['r_info_type'], 'addend': r['r_addend'],
                    'symbol': names.get_symbol(r['r_info_sym']).name}
                   for r in rela.iter_relocations() if lo <= r['r_offset'] < lo + sym['st_size']]
            found[sym.name] = (body, rel)
    return found


def compare(body, rel, va, n):
    tb = target(va, n)
    mask = {r['offset'] + k for r in rel for k in range(r['width'])}
    differ = [i for i in range(min(len(body), n)) if body[i] != tb[i] and i not in mask]
    raw = sum(body[i] == tb[i] for i in range(min(len(body), n)))
    ins = {i.address: i for i in MD.disasm(tb, va)}
    links = collections.defaultdict(set)
    for r in rel:
        at = va + r['offset']
        i = next((ins[a] for a in range(at - 1, at - 4, -1) if a in ins), None)
        if i is None:
            links[r['symbol']].add('no instruction')
        elif i.mnemonic in ('call', 'jmp') and i.op_str.startswith('0x'):
            links[r['symbol']].add(i.op_str)
        else:
            links[r['symbol']].add('rip-relative ' + i.mnemonic)
    return {'length_equal': len(body) == n, 'raw_equal_bytes': raw, 'relocation_bytes': len(mask),
            'differ_outside_relocations': differ, 'instructions': len(ins),
            'links': {k: sorted(v) for k, v in sorted(links.items())},
            'links_consistent': all(len(v) == 1 and 'no instruction' not in v for v in links.values())}


def pair(built):
    """The two instances (Raw, Linked) compile to the same code apart from relocations, and legacy symbol names carry
    no type arguments, so the pairing with the two #115 copies is by symbol order; each copy gets its own instance."""
    names = sorted(built)
    assert len(names) == 2, names
    return list(zip(names, ('Raw', 'Linked')))


def main():
    with open(BIN, 'rb') as f:
        assert sha(f.read()) == TARGET_SHA
    rustc = subprocess.run(['rustc', '+1.95.0', '-vV'], capture_output=True, text=True, check=True).stdout.split(NL)[0]
    print(rustc)
    print('flags', ' '.join(BASE[2:] + DEVICE))
    built = build(WORK / 'build', DEVICE)
    again = build(WORK / 'again', DEVICE)
    assert {k: v[0] for k, v in built.items()} == {k: v[0] for k, v in again.items()}, 'builds differ'
    print('two clean builds: identical record bodies')
    records, bodies = [], b''
    for name, t in pair(built):
        body, rel = built[name]
        va, n = TARGETS[t]
        c = compare(body, rel, va, n)
        print('%s 0x%x: %d B vs %d, raw equal %d, relocation bytes %d, differ outside relocations %d, links consistent %s'
              % (t, va, len(body), n, c['raw_equal_bytes'], c['relocation_bytes'], len(c['differ_outside_relocations']), c['links_consistent']))
        for k, v in c['links'].items():
            print('   ', k[:110], v)
        records.append({'start': va, 'end': va + n, 'target_body_sha256': sha(target(va, n)), 'symbol': name, 'stand_in_type': t,
                        'source_offset': len(bodies), 'source_length': len(body), 'source_body_sha256': sha(body),
                        'relocations': [{k: r[k] for k in ('offset', 'width', 'kind', 'addend')} for r in rel],
                        'relocation_symbols': [r['symbol'] for r in rel], 'comparison': c})
        bodies += body
    controls = []
    for label, flags in (('default ThinLTO import limit (100)', []), ('import limit 30', ['-Cllvm-args=-import-instr-limit=30'])):
        sizes = sorted(len(b) for b, _ in build(WORK / 'control', flags).values())
        print('control %s: record sizes %s (target 1868)' % (label, sizes))
        controls.append({'label': label, 'flags': flags, 'sizes': sizes, 'rejected': 1868 not in sizes})
    ok = (len(records) == 2 and all(c['rejected'] for c in controls) and all(
        r['comparison']['length_equal'] and not r['comparison']['differ_outside_relocations'] and r['comparison']['links_consistent']
        for r in records))
    print('result', 'PASS' if ok else 'FAIL')
    if '--write' in sys.argv and ok:
        (HERE / 'bodies.bin').write_bytes(bodies)
        doc = {'target_sha256': TARGET_SHA, 'compiler': rustc, 'flags': BASE[2:] + DEVICE + ['--emit=obj'],
               'source': 'research/work-items/RE-009-node115-abci-end-block-history/probe/hist.rs',
               'records': records, 'controls': controls}
        (HERE / 'compiled.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + NL)
        print('wrote bodies.bin and compiled.json')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
