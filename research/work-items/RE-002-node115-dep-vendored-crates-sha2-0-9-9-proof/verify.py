"""Offline #115 placement proof. Compare equations without rewriting either input."""
import hashlib
import io
import json
import struct
import sys
import tomllib
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
root = here.parents[2]
sys.path.insert(0, str(root / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError('run without -O')
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
engine = here.parent / 'RE-002-i11389-p20-sha512-engine'
vendor = here.parent / 'RE-002-node115-vendor-inventory'
ed = here.parent / 'RE-009-node115-ed25519-consensus-verify'


def load(path):
    return json.loads(path.read_bytes())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def only(items):
    item, = items
    return item


obj = load(here / 'object.json')
data = (root / 'artifacts/node/115/hl-node').read_bytes()
assert digest(data) == sha
print('node115', sha)
elf = ELFFile(io.BytesIO(data))
assert elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_DYN'
inv = load(vendor / 'inventory.json')
prov = load(here.parent / 'RE-002-build-provenance/provenance-115.json')
assert prov['sha256'] == inv['target']['sha256'] == sha
crate = 'sha2-0.9.9'
prefix = (inv['build_root'] + '/z_vendor/').encode()
entry = only(x for x in inv['vendored'] if x['directory'] == crate)
for file in entry['source_files']:
    assert prefix + f'{crate}/{file}'.encode() in data
fact = only(x for x in prov['facts'] if x['key'] == 'crate.z_vendor_dir' and x['value']['dir'] == crate)
assert data.count(b'z_vendor/sha2-0.9.9/') == fact['evidence']['occurrences'] == 2
lock = (engine / 'harness/Cargo.lock').read_bytes()
assert digest(lock) == '093c2bd990acd4b6615e400447481dfd4b62e68f40ee65fe06db1813586769d1'
pins = {p['name'] + '-' + p['version']: p.get('checksum') for p in tomllib.loads(lock.decode())['package']}
assert pins[crate] == load(vendor / 'archive-checksums.json')[crate]
print(crate, pins[crate], entry['source_files'])

frames = {r['start']: r for r in eh_frame_records(data, sections(data))[1]}
catalog = load(root / 'research/catalogue/byte-coverage.json')
rows = {r['id']: r for r in catalog['windows'] if r['target'] == 'node115'}
shard = load(root / 'research/byte-windows/dep-p20-sha512-engine.json')['windows']
catalog_ids = set(rows)
rows.update({r['id']: r for r in shard})
del catalog
got = elf.get_section_by_name('.got')
dyn = elf.get_section_by_name('.dynsym')
relative, imports = {}, {}
for addr, info, val in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if info == 8:
        relative[addr] = val
    elif info & 0xffffffff == 6:
        imports[addr] = dyn.get_symbol(info >> 32).name


def slot(value):
    table = imports if isinstance(value, str) else relative
    return only(a for a, v in table.items() if v == value
                and got['sh_addr'] <= a < got['sh_addr'] + got['sh_size'])


def read(section, va, size):
    s = elf.get_section_by_name(section)
    off = va - s['sh_addr']
    assert 0 <= off <= s['sh_size'] - size
    start = s['sh_offset'] + off
    return data[start:start+size]


def unique_ro(blob):
    s = elf.get_section_by_name('.rodata')
    b = s.data()
    assert b.count(blob) == 1
    return s['sh_addr'] + b.index(blob)


def window(key):
    row = rows[key]
    va = row['start']
    assert frames[va]['end'] == row['end']
    assert digest(read('.text', va, row['end']-va)) == row['target_body_sha256']
    return va


# Disjoint data evidence. No instruction operands enter this lookup.
h = obj['consts4H512']
iv = bytes.fromhex(h['body'])
assert len(iv) == 64
iv_va = unique_ro(iv)
targets = {h['symbol']: iv_va}
print('H512', hex(iv_va), digest(iv), 'GOT', hex(slot(iv_va)))
for name, (_, path, line, col) in obj['locations'].items():
    file = prefix + path.encode()
    addr = unique_ro(file + b'\0')
    tail = struct.pack('<QII', len(file), line, col)
    va = only(a for a, v in relative.items() if v == addr and read('.data.rel.ro', a+8, 16) == tail)
    targets[name] = va
    print('Location', hex(va), hex(addr), path, line, col)

tags = ['Engine5126finish', 'Engine5126update', 'VerificationKey6verify17']
ids = [r['id'] for r in shard] + ['node115-p01-ed25519-consensus-169bd50']
for tag, key in zip(tags, ids):
    assert tag in obj[tag]['symbol']
    targets[obj[tag]['symbol']] = window(key)
    print('registry', key, 'catalogue', key in catalog_ids)
peers = ['node115-std-16817e0', 'node115-std-1680cbf', 'node115-std-1681da0',
         'node115-crypto-overflow-1681e40', 'node115-sha2-dispatch-5c63e10',
         'node115-vendor-168f400', 'node115-ovf-vendor-168fc40',
         'node115-p01-ed25519-consensus-169bb20']
alias = load(here.parent / 'RE-002-node115-p256-keccak-sha2-link/linked-comparison.json')
add = only(r for r in alias['records'] if r['id'] == 'node115-std-1681da0')
assert add['sha256'] == rows[add['id']]['target_body_sha256']
for key in peers:
    va = window(key)
    label = rows[key]['label']
    if key == add['id']:
        label = add['symbol']
    if 'verify_prehashed' in label:
        label = 'VerificationKey16verify_prehashed'
    names = {s for tag in tags for _, _, _, s in obj[tag]['fields']
             if s.split('17h')[0] in label or (label == 'VerificationKey16verify_prehashed' and label in s)}
    symbol = only(names)
    targets[symbol] = va
    print('peer', key, hex(va), 'raw_equal', rows[key]['raw_equal'])
targets.update(memcpy='memcpy', memset='memset')
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def compare(record, va, body, verbose=False):
    raw = bytes.fromhex(record['body'])
    assert len(raw) == len(body)
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in boundaries
    used = set()
    for off, kind, addend, symbol in record['fields']:
        value = targets[symbol]
        dest = slot(value) if kind == 9 else value
        assert addend == -4 and kind in (2, 4, 9)
        i = only(i for i in ins if i.address + i.size == va + off + 4)
        if kind == 4:
            assert i.mnemonic == 'call' and i.imm_size == 4
        else:
            assert i.disp_size == 4 and any(o.type == cs.x86.X86_OP_MEM and
                                           o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)
        assert raw[off:off+4] == bytes(4)
        assert struct.unpack_from('<i', body, off)[0] == dest + addend - (va + off), 'bad relocation'
        used.update(range(off, off+4))
        if verbose:
            print(f'  +{off:03x} R{kind} -> {dest:#x}', i.mnemonic)
    assert len(used) == 4 * len(record['fields'])
    diff = [n for n, (x, y) in enumerate(zip(raw, body)) if x != y]
    assert used.issuperset(diff), 'bad opcode or literal'
    return diff, ins


def unwind(record, va):
    f = frames[va]
    cie = bytes.fromhex(record['cie'])
    assert read('.eh_frame', f['cie'], len(cie)) == cie
    raw = bytes.fromhex(record['fde'])
    size = struct.unpack('<I', read('.eh_frame', f['fde'], 4))[0] + 4
    actual = read('.eh_frame', f['fde'], size)
    assert len(raw) - size == (4 if va == targets[obj[tags[2]]['symbol']] else 0)
    assert struct.unpack_from('<I', raw)[0] == len(raw)-4 and raw[8:12] == bytes(4)
    assert raw[size:] == bytes(len(raw)-size) and raw[12:size] == actual[12:]
    assert struct.unpack_from('<I', raw, 4)[0] == record['pc32'] - 4
    assert struct.unpack_from('<Ii', actual, 4) == (f['fde']+4-f['cie'], va-f['fde']-8)
    print('  FDE', hex(f['fde']), 'object/target', len(raw), size, 'equal from +12', size-12)


def reject(name, action, reason=None):
    try:
        action()
    except AssertionError as exc:
        assert reason is None or str(exc) == reason
        print('rejected', name)
        return
    raise ValueError('control accepted: ' + name)


previous = load(engine / 'records.json')['models'] + [load(ed / 'match.json')['records'][1]]
total = 0
for tag, old, folder in zip(tags, previous, (engine, engine, ed)):
    record = obj[tag]
    va = targets[record['symbol']]
    body = read('.text', va, frames[va]['end'] - va)
    blob = (folder / ('rebuilt.bin' if folder == ed else 'bodies.bin')).read_bytes()
    start = old.get('offset', old.get('source_offset'))
    assert blob[start:start+len(body)] == bytes.fromhex(record['body'])
    assert [(o, k, a, s.split('17h')[0].split('.llvm')[0]) for o, k, a, s in record['fields']] == [
        (r['offset'], r['type'], r['addend'], r['symbol'].split('17h')[0].split('.llvm')[0])
        for r in old['relocations']]
    print(tag, hex(va), len(body))
    diff, instructions = compare(record, va, body, True)
    print('  raw unequal', len(diff), 'offsets', *diff, 'unexplained 0')
    total += len(diff)
    unwind(record, va)
    if folder == ed:
        assert [r['offset'] for r in old['relocations'] if not r['bound']] == [105, 164, 283]
        load_update = only(i for i in instructions if i.address+i.size == va+168)
        assert load_update.mnemonic == 'mov' and load_update.op_str.startswith('rbx,')
        finish = only(i for i in instructions if i.address+i.size == va+287)
        assert finish.mnemonic == 'call' and finish.operands[0].imm == targets[obj[tags[0]]['symbol']]
        live = [i for i in instructions if va+168 <= i.address < finish.address]
        assert not any(cs.x86.X86_REG_RBX in i.regs_access()[1] or i.group(cs.CS_GRP_JUMP) for i in live)
        calls = [hex(i.address) for i in live if i.mnemonic == 'call' and i.op_str == 'rbx']
        assert len(calls) == 3
        print('update via callee-saved rbx', *calls, 'finish', hex(finish.address))
        broken = bytearray(body)
        broken[164] ^= 8
        reject('wrong update GOT field', lambda: compare(record, va, bytes(broken)), 'bad relocation')
reject('corrupt H512', lambda: unique_ro(bytes([iv[0] ^ 1]) + iv[1:]))
assert total == 94 and sum(len(obj[t]['fields']) for t in tags) == 31
print('total raw unequal', total, 'all 31 equations satisfied')
