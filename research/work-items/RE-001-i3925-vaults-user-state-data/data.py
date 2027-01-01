"""Four data objects that two readers of a vault's user state name in node #115 (issue #3925).

  data.py                        recheck compiled.bin and records.json against the node and the shard, then the controls
  data.py --objects DIR          also require the same bytes from the objects that rebuild.sh left in DIR
  data.py --objects DIR --write  rewrite compiled.bin, records.json and shard-rows.json

A `record` is a &str: a pointer to the text and its length. A `vtable` is that of a visitor without fields as
`dyn Expected`: null drop, size 0, align 1, one method. The compiled object has a relocation where the node has a
R_X86_64_RELATIVE word; both words are zero in the files. For a record the node's addend must hold the compiled text, for a
vtable it must be the start of a function equal to the compiled method outside its one relocation field, whose field must
lead to the compiled text. All other bytes are compared without a mask. The node is read as data and never run.
"""
import argparse
import glob
import hashlib
import json
from pathlib import Path
import struct

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REL = HERE.relative_to(ROOT).as_posix()
SHARD = 'research/data-windows/five-vaults-user-state-1225.json'
# address: (kind, symbol of probe.rs, reader of the node that names it)
OBJECTS = {0x64200b8: ('record', 'R_USER_STATE_4', 0x1e8fbd0), 0x6424d70: ('vtable', 'V_USER_STATE', 0x1e8fbd0),
           0x647b3a8: ('record', 'R_USER_STATE_4', 0x4010050), 0x647fda0: ('vtable', 'V_USER_STATE', 0x4010050)}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.raw = NODE.read_bytes()
        need(sha(self.raw) == SHA, 'wrong node')
        with NODE.open('rb') as f:
            self.sec = [(s.name, s['sh_addr'], s['sh_offset'], s['sh_size']) for s in ELFFile(f).iter_sections()
                        if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
        by = {s[0]: s for s in self.sec}
        _, _, o, n = by['.rela.dyn']
        self.rel = {}
        for a, i, d in struct.iter_unpack('<QQq', self.raw[o:o + n]):
            self.rel[a] = i & 0xffffffff, i >> 32, d
        (_, ha, ho, hn), (_, ea, eo, _) = by['.eh_frame_hdr'], by['.eh_frame']
        count, self.fde = struct.unpack_from('<I', self.raw, ho + 8)[0], {}
        for k in range(count):
            a, f = struct.unpack_from('<ii', self.raw, ho + 12 + 8 * k)
            self.fde[a + ha] = struct.unpack_from('<I', self.raw, f + ha - ea + eo + 12)[0]

    def section(self, a):
        return next(n for n, va, _, size in self.sec if va <= a < va + size)

    def read(self, a, n):
        _, va, off, size = next(s for s in self.sec if s[1] <= a < s[1] + s[3])
        need(a + n <= va + size, 'read past a section')
        return self.raw[off + a - va:off + a - va + n]

    def consumer(self, f, a):
        """First instruction of the reader f that names a."""
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs.detail = True
        for i in cs.disasm(self.read(f, self.fde[f]), f):
            if any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                   and i.address + i.size + o.mem.disp == a for o in i.operands):
                return i
        raise ValueError(f'{f:#x} does not name {a:#x}')


def compiled(folder):
    """{symbol: (bytes, slot offset, text, method bytes, method field)} from the post-ThinLTO object of probe.rs."""
    for path in sorted(glob.glob(str(folder / '*.rcgu.o'))):
        e = ELFFile(open(path, 'rb'))
        table = e.get_section_by_name('.symtab')
        syms = list(table.iter_symbols()) if table else []
        if not any(s.name == 'V_USER_STATE' and isinstance(s['st_shndx'], int) for s in syms):
            continue
        secs = list(e.iter_sections())
        rela = {s['sh_info']: list(s.iter_relocations()) for s in secs if isinstance(s, RelocationSection)}

        def follow(index, at):
            r, = [r for r in rela[index] if r['r_offset'] == at]
            s = syms[r['r_info_sym']]
            return r['r_info_type'], s['st_shndx'], s['st_value'] + r['r_addend']

        out = {}
        for name in ('R_USER_STATE_4', 'V_USER_STATE'):
            s = next(s for s in syms if s.name == name)
            i, o = s['st_shndx'], s['st_value']
            if name[0] == 'R':
                body = secs[i].data()[o:o + s['st_size']]
                kind, j, k = follow(i, o)
                need(kind == 1, 'slot type')
                out[name] = body, 0, secs[j].data()[k:k + struct.unpack_from('<Q', body, 8)[0]].decode(), b'', None
                continue
            kind, j, k = follow(i, o + 8)  # V_USER_STATE is the fat pointer; its second word names the vtable
            need(kind == 1 and k == 0 and [r['r_offset'] for r in rela[j]] == [24], 'vtable slots')
            kind, m, p = follow(j, 24)
            need(kind == 1 and p == 0, 'method slot')
            code = secs[m].data()
            field, = [r['r_offset'] for r in rela[m]]
            kind, t, q = follow(m, field)
            need(kind == 2, 'method field')
            size = code[code.index(b'\xba') + 1]  # mov edx, length
            out[name] = secs[j].data(), 24, secs[t].data()[q + 4:q + 4 + size].decode(), code, field
        return out
    raise ValueError('no object of probe.rs')


def row_of(node, a, body, slot, text, code, field, offset):
    kind, name, reader = OBJECTS[a]
    i = node.consumer(reader, a)
    row = dict(address=hex(a), size=len(body), kind=kind, symbol=name, offset=offset, sha256=sha(body), section=node.section(a),
               reader=hex(reader), instruction=hex(i.address), text=text,
               relocations=[dict(offset=slot, width=8, kind=8, addend=node.rel[a + slot][2])])
    if kind == 'vtable':
        row.update(method=code.hex(), method_field=field)
    return row


def check(node, rows, data):
    need([int(r['address'], 16) for r in rows] == sorted(OBJECTS), 'set')
    end = 0
    for r in rows:
        a, n = int(r['address'], 16), r['size']
        kind, name, reader = OBJECTS[a]
        body = data[r['offset']:r['offset'] + n]
        need((r['kind'], r['symbol'], int(r['reader'], 16)) == (kind, name, reader), f'{a:#x}: plan')
        need(r['offset'] == end and len(body) == n and sha(body) == r['sha256'], f'{a:#x}: stored bytes')
        end += n
        need(body == node.read(a, n), f'{a:#x}: differs from the node')
        need(node.section(a) == node.section(a + n - 1) == r['section'], f'{a:#x}: section')
        need(hex(node.consumer(reader, a).address) == r['instruction'], f'{a:#x}: instruction')
        slot, = r['relocations']
        need({x - a for x in range(a, a + n) if x in node.rel} == {slot['offset']}, f'{a:#x}: slot set')
        need(node.rel[a + slot['offset']] == (8, 0, slot['addend']) and slot['kind'] == 8 and slot['width'] == 8, f'{a:#x}: addend')
        text, to = r['text'].encode(), slot['addend']
        if kind == 'record':
            need(body == struct.pack('<QQ', 0, len(text)) and node.read(to, len(text)) == text, f'{a:#x}: text')
            continue
        need(body == struct.pack('<QQQQ', 0, 0, 1, 0), f'{a:#x}: vtable words')
        code, field = bytes.fromhex(r['method']), r['method_field']
        need(node.fde.get(to) == len(code), f'{a:#x}: the slot is no function of {len(code)} bytes')
        there = node.read(to, len(code))
        need(there[:field] + there[field + 4:] == code[:field] + code[field + 4:], f'{a:#x}: method')
        at = to + field + 4 + struct.unpack_from('<i', there, field)[0]
        need(node.read(at, len(text)) == text, f'{a:#x}: text of the method')
    need(end == len(data), 'length')


def shard(rows):
    return [dict(id=f"node115-vaults-user-state-{int(r['address'], 16):x}", target='node115', component='vaults',
                 label=f"{r['kind']} of \"{r['text']}\" read by {r['reader']}", section=r['section'], address=int(r['address'], 16),
                 size=r['size'], target_body_sha256=r['sha256'],
                 source=dict(path=f'{REL}/compiled.bin', encoding='binary', offset=r['offset'], length=r['size'], body_sha256=r['sha256']),
                 source_kind='rustc 1.95.0 data of probe.rs',
                 boundary_basis='Complete compiled object and the RIP-relative operand of a registered function',
                 evidence=f'{REL}/records.json', relocations=dict(path=f'{REL}/records.json', pointer=['objects', k, 'relocations']))
            for k, r in enumerate(rows)]


def controls(node, rows, data):
    def rejected(name, rows, data):
        try:
            check(node, rows, data)
        except (ValueError, KeyError, StopIteration, struct.error):
            print(f'CONTROL {name}: rejected')
            return
        raise SystemExit(f'control accepted: {name}')

    for at in range(len(data)):
        bad = bytearray(data)
        bad[at] ^= 1
        new = json.loads(json.dumps(rows, sort_keys=True))
        for r in new:  # with adapted digests, so that only the comparison with the node can notice it
            r['sha256'] = sha(bad[r['offset']:r['offset'] + r['size']])
        try:
            check(node, new, bytes(bad))
        except ValueError:
            continue
        raise SystemExit(f'control accepted: byte {at}')
    print(f'CONTROL one bit flipped in each of {len(data)} bytes: rejected')

    def edit(k, change):
        new = json.loads(json.dumps(rows, sort_keys=True))
        change(new[k])
        return new

    rejected('a slot addend changed', edit(0, lambda r: r['relocations'][0].update(addend=r['relocations'][0]['addend'] + 1)), data)
    rejected('a slot removed', edit(1, lambda r: r.update(relocations=[])), data)
    rejected('another text', edit(2, lambda r: r.update(text='struct UserState with 5 elements')), data)
    rejected('another method', edit(3, lambda r: r.update(method=r['method'][:-2] + '00')), data)
    rejected('the other reader', edit(0, lambda r: r.update(reader='0x4010050')), data)
    rejected('one object dropped', rows[:-1], data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objects', type=Path)
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    node = Node()
    if a.objects:
        fresh, rows, data = compiled(a.objects), [], b''
        for at in sorted(OBJECTS):
            made = fresh[OBJECTS[at][1]]
            rows.append(row_of(node, at, *made, len(data)))
            data += made[0]
        doc = dict(target_sha256=SHA, objects=rows)
        if a.write:
            (HERE / 'compiled.bin').write_bytes(data)
            (HERE / 'records.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
            (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=shard(rows)), separators=(',', ':'), sort_keys=True) + '\n')
        need(data == (HERE / 'compiled.bin').read_bytes() and doc == json.loads((HERE / 'records.json').read_text()), 'the rebuild differs')
        print(f'BUILD PASS: {len(rows)} objects compiled again')
    rows, data = json.loads((HERE / 'records.json').read_text())['objects'], (HERE / 'compiled.bin').read_bytes()
    check(node, rows, data)
    need(json.loads((ROOT / SHARD).read_text())['data_windows'] == shard(rows), 'the shard differs')
    print(f'CHECK PASS: {len(rows)} objects, {len(data)} bytes')
    controls(node, rows, data)
    print('CONTROLS PASS')


if __name__ == '__main__':
    main()
