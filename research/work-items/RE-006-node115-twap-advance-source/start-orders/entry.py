"""Bind the defined tree function to each start and check promotion predicates."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
c = runpy.run_path(str(root/'RE-006-node115-twap-finish-source/order-insert/edges.py'))
w = Path(sys.argv[1])
rows = json.loads((w/'windows.json').read_text())
digest = c['digest']


def run(*args):
    return subprocess.check_output(args, text=True)


for variant, base in [('narrow', 0x4dd1790), ('wide', 0x4dd7800)]:
    d = w/variant
    row, = [r for r in rows if r['label'] == variant]
    edge, = [r for r in row['relocations'] if r['source_offset'] == 609]
    assert edge['kind'] == 'R_X86_64_PLT32' and edge['target'] == base
    assert '4tree6insert' in edge['symbol']
    (obj, sym), = [(o, l.split()) for o in sorted((d/'a').glob('*.o'))
                   for l in run('objdump', '-t', o).splitlines()
                   if ' F ' in l and l.split()[-1] == edge['symbol']]
    assert sym[1:3] == ['g', 'F'] and int(sym[0], 16) == 0
    section = sym[3]
    run('objcopy', '-O', 'binary', '-j', section, obj, w/'entry')
    raw = (w/'entry').read_bytes()
    assert len(raw) == int(sym[4], 16) == 1354
    target = c['get'](base, 1360)
    assert c['frames'][base] == base + len(target)
    print(variant, 'tree.rs', digest((d/'tree.rs').read_bytes()))
    print(hex(row['start']+608), edge)
    print(run('objdump', '-drw', '-Mintel', '-j', section, obj).split('Disassembly')[1])
    for ins in c['md'].disasm(target, base):
        print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or '-')
    # Test search tag, ring length and the conjunction leading to promotion.
    prefix = target[0x1a9:0x1be]
    assert prefix.hex() == '4885c00f95c1498b77184883fe40400f93c74084f9'
    pos = raw.index(prefix)
    assert raw.count(prefix) == 1
    for data, start in [(target, 0x1a9), (raw, pos)]:
        j = start + len(prefix)
        assert data[j:j+2] == bytes.fromhex('0f84')
        end = j + 6 + int.from_bytes(data[j+2:j+6], 'little', signed=True)
        assert end == (0x25a if data is target else 0x254)
        call = 0x1ff if data is target else 0x1f9
        assert j + 6 < call < end and data[call] == 0xe8
        print('predicate', hex(start), 'skip to', hex(end))
        assert data[0x4d2:0x4d6] == bytes.fromhex('c6432202')
    for k in range(len(prefix)):
        bad = bytearray(target)
        bad[0x1a9+k] ^= 1
        assert bad[0x1a9:0x1be] != raw[pos:pos+len(prefix)]
    print('21 predicate mutations rejected')
    print('raw', len(raw), digest(raw), 'target', len(target), digest(target),
          'equal positions', sum(x == y for x,y in zip(raw,target)))
    row['entry_source_sha256'] = digest((d/'tree.rs').read_bytes())
    (w/(variant+'-entry.hex')).write_text(raw.hex()+'\n')
(w/'windows.json').write_text(json.dumps(rows, indent=2, sort_keys=True)+'\n')
