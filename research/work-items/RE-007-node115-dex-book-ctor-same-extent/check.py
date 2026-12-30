#!/usr/bin/env python3
"""Offline check: compare body.bin with #115 0x38cca40..0x38ccc1d under the registry rules."""
import hashlib, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
def main():
    doc = json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    img = (ROOT / doc['target']['path']).read_bytes()
    assert hashlib.sha256(img).hexdigest() == doc['target']['sha256']
    w, rec = doc['windows'][0], doc['records'][0]
    text = ELFFile(open(ROOT / doc['target']['path'], 'rb')).get_section_by_name('.text')
    off = text['sh_offset'] + w['start'] - text['sh_addr']
    target = img[off:off + w['end'] - w['start']]
    source = (HERE / 'body.bin').read_bytes()
    assert hashlib.sha256(target).hexdigest() == w['target_body_sha256']
    assert hashlib.sha256(source).hexdigest() == w['source']['body_sha256']
    res = byte_progress.compare(source, target, rec['relocations'])
    print('window', hex(w['start']), hex(w['end']), 'target', len(target), 'source', len(source))
    for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
              'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified'):
        print(k, res[k])
    bad = set(res['non_relocation_difference_offsets'])
    print('non-relocation difference offsets', sorted(bad))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ti = {i.address: i for i in md.disasm(target, 0)}
    si = {i.address: i for i in md.disasm(source, 0)}
    print('instructions with non-relocation differences (offset: target | source):')
    for a in sorted(ti):
        i = ti[a]
        if bad & set(range(a, a + i.size)):
            j = si.get(a)
            print('  +0x%03x: %s %s | %s' % (a, i.mnemonic, i.op_str, (j.mnemonic + ' ' + j.op_str) if j else '-'))
    return 0
if __name__ == '__main__':
    sys.exit(main())
