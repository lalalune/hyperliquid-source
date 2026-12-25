"""RE-012 #3911. Predict RPC decoder displacements without reading its operands."""
import json
import re
import runpy
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

root = Path(__file__).resolve().parents[1]
base = runpy.run_path(str(root.parent / 'RE-012-i3911-b-lz4-dictionary/compressor-placement/replay.py'))
section, digest, code = (base[k] for k in ('section', 'digest', 'code'))
node, relative, got = (base[k] for k in ('NODE', 'relative', 'got'))
records = (root / 'records.json').read_bytes()
assert digest(records) == '95b10722319faa42cc7bb98138bb71080db870dedbcb9245fe8a8adf5d24a224'
doc = json.loads(records)
rec, = doc['records']
src = (root / 'rebuilt.bin').read_bytes()
assert digest(src) == rec['source_body_sha256']
pc, n = 0x477f8c0, 2658
assert len(src) == n and rec['start'] == pc
eh = section('.eh_frame')
f = base['fde'][pc]
delta, size = unpack_from('<iI', node, f-eh['sh_addr']+eh['sh_offset']+8)
assert (f+8+delta, size) == (pc, n)
call = code(0x5ab57d5, 6)
assert call[:2] == b'\xff\x15'
slot = 0x5ab57db + unpack_from('<i', call, 2)[0]
assert relative[slot] == pc
print('RPC 5ab57d5', call.hex(), hex(slot), hex(pc), 'FDE', hex(f), n, digest(src))

# Function layout constraints from the earlier helper comparisons.
layout = runpy.run_path(str(root/'compare.py'))['ROLES']
data = section('.data.rel.ro')
ro = base['ro']['sh_addr']
const = base['const']
core = {}
for a, v in relative.items():
    if not data['sh_addr'] <= a <= data['sh_addr']+data['sh_size']-24:
        continue
    length, line, col = unpack_from('<QII', node, a-data['sh_addr']+data['sh_offset']+8)
    if length < 256 and const[v-ro:v-ro+length].endswith(b'/library/core/src/slice/index.rs'):
        core.setdefault((line, col), []).append(a)
imports = {}
for a, t, v in iter_unpack('<QQq', section('.rela.dyn').data()):
    if t & 0xffffffff == 6:
        imports.setdefault(base['dyn'].get_symbol(t >> 32).name, []).append(a)
plt = section('.plt')
resume, = [plt['sh_addr']+16*(i+1) for i,r in enumerate(section('.rela.plt').iter_relocations())
           if base['dyn'].get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
limit = b'lz4 bytes over limit'
assert const.count(limit) == 1
anchor = ro + const.index(limit)


def choose(options, center):
    ranked = sorted((abs(x-center), x) for x in options)
    assert len(ranked) == 1 or ranked[0][0] < ranked[1][0]
    return ranked[0][1], [x for _, x in ranked[1:]]


def resolve(role, kind):
    if role.startswith('/'):
        path, line, col = role.split(':')
        key = int(line), int(col)
        return choose(core[key] if path == '/slice/index.rs' else
                      base['locations'][path[5:], *key], base['center'])
    if role in ('memmove', 'memset'):
        address, = imports[role]
    elif role == '_Unwind_Resume':
        address = resume
    elif role.startswith('_'):
        address, = [a for a, pattern in layout.items() if pattern in role]
        h = doc['helpers'][hex(address)]
        assert digest(code(address, h['node'])) == h['target_sha256']
        if kind == 9:
            address, = [a for a, v in relative.items() if v == address and
                        got['sh_addr'] <= a < got['sh_addr']+got['sh_size']]
    else:
        raw = bytes.fromhex(role)
        return choose([ro+m.start() for m in re.finditer(re.escape(raw), const)], anchor)
    return address, []


placed = bytearray(src)
controls = []
used = set()
for r, b in zip(rec['relocations'], rec['bindings'], strict=True):
    off, kind = r['offset'], r['kind']
    assert all(b[k] == v for k, v in r.items()) and kind in (2, 4, 9)
    assert not used.intersection(range(off, off+4))
    used.update(range(off, off+4))
    assert rec['source_va']+off+4+unpack_from('<i', src, off)[0] == b['source_operand']
    addr, others = resolve(b['role'], kind)
    value = pack('<i', addr-(pc+off+4))
    placed[off:off+4] = value
    controls.extend((off, alt) for alt in [addr+1, *others])
    print(hex(off), kind, b['role'], hex(addr), value.hex(), 'alternatives', len(others))

target = code(pc, n)
assert len(used) == 184 and placed == target
for off, alt in controls:
    assert pack('<i', alt-(pc+off+4)) != target[off:off+4]
for i in range(n):
    placed[i] ^= 1
    assert placed != target
    placed[i] ^= 1
print('raw', sum(a == b for a,b in zip(src,target)), 'placed', n, digest(placed),
      'no masks; rejected', len(controls), 'destinations and', n, 'bit flips')
