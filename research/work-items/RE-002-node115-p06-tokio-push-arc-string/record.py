"""Static comparison of #115 tokio 1.53.1 mpsc list::Tx<T>::push at 0x581aab0 with a rustc 1.95.0 cargo ThinLTO rebuild."""
import argparse
import difflib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x581AAB0, 0x581ACA9
TOKEN = 'list11Tx$LT$T$GT$4push17h'
CLEANUP_SLOT, DROP_SLOW = 0x64E4CB8, 0x5A8E7C0
KINDS = {2: 'R_X86_64_PC32', 4: 'R_X86_64_PLT32', 9: 'R_X86_64_GOTPCREL', 41: 'R_X86_64_GOTPCRELX', 42: 'R_X86_64_REX_GOTPCRELX'}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, what):
    if not ok:
        raise SystemExit('check failed: %s' % (what,))


def node():
    data = NODE.read_bytes()
    require(sha(data) == NODE_SHA, 'node #115 SHA-256')
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    base = text['sh_addr'] - text['sh_offset']
    out = subprocess.run(['readelf', '--debug-dump=frames', str(NODE)], capture_output=True, check=True).stdout
    fde = re.search(rb'FDE cie=[0-9a-f]+ pc=0*%x\.\.0*%x' % (START, END), out)
    require(fde is not None, 'FDE %x..%x' % (START, END))
    relative = {}
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                if r['r_info_type'] == 8:
                    relative[r['r_offset']] = r['r_addend']
    return data, base, relative


def build(out):
    shutil.rmtree(out, ignore_errors=True)
    env = {**os.environ, 'RUSTFLAGS': '-Csave-temps', 'CARGO_INCREMENTAL': '0'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--quiet', '--release', '--offline', '--locked',
                    '--manifest-path', str(HERE / 'probe/Cargo.toml'), '--target-dir', str(out)], env=env, check=True)
    found = []
    for path in sorted((out / 'release/deps').glob('pushprobe-*.rcgu.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        symtab = elf.get_section_by_name('.symtab')
        for s in symtab.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC' or TOKEN not in s.name or not s['st_size']:
                continue
            sec = elf.get_section(s['st_shndx'])
            body = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
            rels = []
            for r in elf.iter_sections():
                if isinstance(r, RelocationSection) and r['sh_info'] == s['st_shndx']:
                    for x in r.iter_relocations():
                        ref = symtab.get_symbol(x['r_info_sym'])
                        name = ref.name or elf.get_section(ref['st_shndx']).name
                        rels.append(dict(offset=x['r_offset'] - s['st_value'], width=4, kind=x['r_info_type'],
                                         addend=x['r_addend'], symbol=name))
            found.append((s.name, body, sorted(rels, key=lambda r: r['offset'])))
    return found


def insns(b):
    return [(i.address, i.mnemonic + ' ' + i.op_str) for i in MD.disasm(b, 0)]


def compare(src, native, rels):
    mask = set()
    for r in rels:
        mask.update(range(r['offset'], r['offset'] + r['width']))
    diff = [i for i in range(len(native)) if i not in mask and (i >= len(src) or src[i] != native[i])]
    norm = lambda L: [re.sub(r'0x[0-9a-f]{3,}', 'A', re.sub(r'\[rip [+-] 0x[0-9a-f]+\]', '[rip]', t)) for _, t in L]
    a, b = insns(native), insns(src)
    sm = difflib.SequenceMatcher(None, norm(a), norm(b), autojunk=False)
    ops = [dict(op=t, node=[hex(START + a[k][0]) + ' ' + a[k][1] for k in range(i1, i2)],
                rebuild=['+%#x ' % b[k][0] + b[k][1] for k in range(j1, j2)])
           for t, i1, i2, j1, j2 in sm.get_opcodes() if t != 'equal']
    return dict(bytes=len(native), source_bytes=len(src), relocation_bytes=len(mask),
                raw_equal_bytes=sum(1 for i in range(min(len(src), len(native))) if src[i] == native[i]),
                non_relocation_bytes=len(native) - len(mask), differing_non_relocation_bytes=len(diff),
                differing_offsets=diff, same_length=len(src) == len(native),
                relocation_qualified=len(src) == len(native) and not diff, instruction_differences=ops)


def audit(out, write):
    data, base, relative = node()
    require(relative.get(CLEANUP_SLOT) == DROP_SLOW, 'cleanup GOT slot')
    native = data[START - base:END - base]
    print('node #115', NODE_SHA, 'FDE %#x..%#x' % (START, END), len(native), 'B, target sha256', sha(native))
    print('cleanup GOT slot %#x R_X86_64_RELATIVE -> %#x (Arc<String>::drop_slow)' % (CLEANUP_SLOT, DROP_SLOW))
    found = build(out)
    require(len(found) >= 2, 'push bodies')
    bodies = {b for _, b, _ in found}
    print('compiled push bodies:', len(found), 'distinct byte strings:', len(bodies))
    name, body, rels = min(found, key=lambda f: (f[1], f[0]))
    cmp = compare(body, native, rels)
    print('chosen', name, len(body), sha(body))
    print({k: v for k, v in cmp.items() if k not in ('instruction_differences',)})
    for d in cmp['instruction_differences']:
        print('  ', d)
    links = []
    for r in rels:
        disp = int.from_bytes(native[r['offset']:r['offset'] + 4], 'little', signed=True)
        va = START + r['offset'] - r['addend'] + disp
        link = dict(offset=r['offset'], kind=KINDS.get(r['kind'], r['kind']), symbol=r['symbol'], node_va=hex(va))
        if r['kind'] in (9, 41, 42):
            require(va in relative, ('GOT slot', hex(va)))
            link['got_destination'] = hex(relative[va])
        links.append(link)
        print('  reloc', r['offset'], link['kind'], r['addend'], '->', link['node_va'], link.get('got_destination', ''), r['symbol'][:90])
    require(any('drop_slow' in r['symbol'] and r['kind'] in (9, 41, 42) for r in rels), 'drop_slow through GOT')
    others = [compare(b, native, r)['differing_non_relocation_bytes'] for _, b, r in found]
    print('differing non-relocation bytes per compiled body:', sorted(others))
    rec = dict(start=START, end=END, symbol=name, target_body_sha256=sha(native), source_offset=0,
               source_length=len(body), source_body_sha256=sha(body),
               relocations=[{k: r[k] for k in ('offset', 'width', 'kind', 'addend')} for r in rels],
               links=links, comparison=cmp,
               all_bodies=dict(count=len(found), distinct=len(bodies), differing_non_relocation_bytes=sorted(others)))
    result = dict(target_sha256=NODE_SHA, records=[rec])
    for fname, blob in (('bodies.bin', body), ('records.json', (json.dumps(result, indent=1) + '\n').encode())):
        path = HERE / fname
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, fname)
        print(fname, sha(blob))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    audit(args.out.resolve(), args.write)
