"""Register node 115 drop_in_place leaves: empty drop glue (ret, 1 byte) and write-adapter thunks (mov rdi,[rdi+off]; jmp, 9 bytes).

build OBJECT   extract the compiled bodies from the object made by build.sh, select the node candidates and write records.json and the shard
verify         recheck bodies.bin, records.json and the window shard against the authenticated node
A node candidate is selected only when (1) one .eh_frame FDE covers exactly its extent, (2) its bytes equal the compiled body outside
the jmp rel32, (3) an R_X86_64_RELATIVE slot holds its address and the two following words read as a vtable size and alignment, and
(4) for a thunk, the jmp lands on the start of a registered window whose label names the drop of an io::Error-carrying Option/Result.
"""
import hashlib, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-core-drop-forward-thunks'))
sys.path.insert(0, str(ROOT / 'tools'))
import thunks as base
import fde_extents
from packet_files import packet_row

TARGET = base.TARGET
SHARD = 'research/byte-windows/dep-rust-core-drop-slot-leaves.json'
PKT = 'research/work-items/RE-002-node115-core-drop-slot-leaves'
NAMES = [('ret', 'drop_in_place$LT$leaves..Quiet$GT$', 1), ('at8', 'drop_in_place$LT$leaves..Adapter$LT$leaves..V$GT$$GT$', 9),
         ('at16', 'drop_in_place$LT$leaves..Wide$LT$leaves..V$GT$$GT$', 9)]
CANDIDATES = [(0x2AA96A0, 'ret'), (0x2DF19B0, 'ret'), (0x2DF6930, 'ret'), (0x4750A00, 'at8'), (0x2ECAEE0, 'at16')]
DEST_WORDS = ('io..error..Error', 'io5error5Error', 'io::Error')
sha = base.sha


def windows():
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    out = {}
    for p in ['research/byte-windows.json'] + reg['shards']:
        if p != SHARD:
            for w in json.loads((ROOT / p).read_text()).get('windows', []):
                if w.get('target') == 'node115':
                    out[w['start']] = w
    return out


class Node(base.Node):
    def __init__(self):
        super().__init__()
        self.rev = {s: t for t, ss in self.slots.items() for s in ss}

    def method(self, slot):
        return self.rev.get(slot)


def fdes(n):
    return {f['start']: f['end'] for f in fde_extents.eh_frame_records(n.data)[1]}


def examine(n, ws, fd, layout, bodies, a, kind):
    off, size = layout[kind]
    if fd.get(a) != a + size:
        return None, 'no FDE covers exactly this extent'
    code, src = n.code(a, size), bodies[off:off + size]
    keep = 1 if kind == 'ret' else 5
    if code[:keep] != src[:keep] or (kind != 'ret' and code[4] != 0xE9):
        return None, 'bytes differ from the compiled body'
    rec = dict(start=a, end=a + size, kind=kind, source_offset=off)
    if kind != 'ret':
        dest = a + size + struct.unpack('<i', code[5:])[0]
        w = ws.get(dest)
        if w is None or 'drop' not in w['label'] or not any(k in w['label'] for k in DEST_WORDS):
            return None, 'jmp target is not a registered io::Error drop window'
        rec.update(dest=dest, dest_id=w['id'], dest_label=w['label'])
    tables = []
    for s in n.slots.get(a, []):
        sz, al = n.word(s + 8), n.word(s + 16)
        if s + 8 not in n.relocated and s + 16 not in n.relocated and 0 < al <= 4096 and al & (al - 1) == 0 and sz % al == 0:
            tables.append(dict(slot=s, size=sz, align=al))
    if not tables:
        return None, 'no vtable drop slot holds it'
    first = n.method(tables[0]['slot'] + 24)
    w = ws.get(first)
    tables[0].update(first_method=first, first_method_id=w['id'] if w else None, first_method_component=w.get('component') if w else None)
    rec['vtables'] = tables
    return rec, None


def layout_of():
    layout, off = {}, 0
    for kind, _, size in NAMES:
        layout[kind] = (off, size)
        off += size
    return layout


def build(obj):
    elf = ELFFile(open(obj, 'rb'))
    syms = [s for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type'] == 'STT_FUNC']
    bodies, relocs = bytearray(), {}
    for kind, name, size in NAMES:
        (s,) = [s for s in syms if name in s.name]
        sec = elf.get_section(s['st_shndx'])
        code = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
        assert len(code) == size, (kind, code)
        rela = elf.get_section_by_name('.rela' + sec.name)
        rs = []
        if rela is not None:
            symtab = elf.get_section(rela['sh_link'])
            rs = [dict(offset=r['r_offset'] - s['st_value'], width=4, kind=r['r_info_type'], addend=r['r_addend'],
                       symbol=elf.get_section(symtab.get_symbol(r['r_info_sym'])['st_shndx']).name) for r in rela.iter_relocations()]
        if kind == 'ret':
            assert code == b'\xc3' and rs == []
        else:
            assert [(x['offset'], x['kind']) for x in rs] == [(5, 4)] and 'Result$LT$$LP$$RP$$C$std..io..error..Error' in rs[0]['symbol'], rs
        relocs[kind] = rs
        bodies += code
    bodies = bytes(bodies)
    (HERE / 'bodies.bin').write_bytes(bodies)
    n, ws, layout = Node(), windows(), layout_of()
    fd = fdes(n)
    records, rejected = [], []
    for a, kind in CANDIDATES:
        rec, why = examine(n, ws, fd, layout, bodies, a, kind)
        if rec is None:
            rejected.append(dict(start=a, kind=kind, reason=why))
            continue
        o, size = layout[kind]
        rec.update(source_body_sha256=sha(bodies[o:o + size]), target_body_sha256=sha(n.code(a, size)), relocations=relocs[kind])
        records.append(rec)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(bodies), records=records, rejected=rejected), indent=1) + chr(10))
    shard = []
    for i, r in enumerate(records):
        v = r['vtables'][0]
        where = 'drop slot of the vtable at 0x%x, size %d, align %d' % (v['slot'], v['size'], v['align'])
        if r['kind'] == 'ret':
            label = 'core::ptr::drop_in_place of a %d-byte type whose Drop impl compiles to nothing (%s): empty drop glue (0x%x)' % (v['size'], where, r['start'])
            kind = 'rustc 1.95.0 ET_REL rebuild (drop_in_place of a type with an empty Drop impl, packet leaves.rs)'
        else:
            field = 8 if r['kind'] == 'at8' else 16
            label = ('core::ptr::drop_in_place of a fmt::Write adapter (%s): loads its io::Result<()> / Option<io::Error> word at +%d and '
                     'tail-jumps to the drop glue at 0x%x (0x%x)') % (where, field, r['dest'], r['start'])
            kind = 'rustc 1.95.0 ET_REL rebuild (drop_in_place of an io::Write fmt adapter, packet leaves.rs)'
        o, size = layout[r['kind']]
        shard.append(dict(id='node115-core-drop-slot-leaf-%x' % r['start'], component=v['first_method_component'] or 'foundation', dependency='rust-core', target='node115',
                          label=label, start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                          source=dict(path=PKT + '/bodies.bin', encoding='binary', offset=o, length=size, body_sha256=sha(bodies[o:o + size])),
                          source_kind=kind, boundary_basis='Complete .eh_frame .text FDE and whole rustc 1.95.0 STT_FUNC in its own section',
                          evidence=PKT + '/records.json',
                          relocations=dict(path=PKT + '/records.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=shard), indent=1) + chr(10))


def verify():
    n, ws, layout = Node(), windows(), layout_of()
    fd = fdes(n)
    bodies = (HERE / 'bodies.bin').read_bytes()
    top = json.loads((HERE / 'records.json').read_text())
    assert top['target_sha256'] == TARGET and top['bodies_sha256'] == sha(bodies)
    shard = {w['start']: w for w in json.loads((ROOT / SHARD).read_text())['windows']}
    assert sorted(shard) == sorted(r['start'] for r in top['records'])
    for i, r in enumerate(top['records']):
        rec, why = examine(n, ws, fd, layout, bodies, r['start'], r['kind'])
        assert rec is not None and rec.get('dest') == r.get('dest') and rec['vtables'] == r['vtables'], (hex(r['start']), why)
        o, size = layout[r['kind']]
        t = n.code(r['start'], size)
        assert sha(t) == r['target_body_sha256']
        w = packet_row(shard[r['start']], HERE.name)  # as this packet registered it
        assert w['end'] == r['end'] and w['source']['offset'] == o and w['source']['body_sha256'] == sha(bodies[o:o + size])
        assert w['relocations']['pointer'] == ['records', i, 'relocations']
        v = r['vtables'][0]
        same = sum(a == b for a, b in zip(t, bodies[o:o + size]))
        tail = ' jmp 0x%x (%s);' % (r['dest'], r['dest_id']) if 'dest' in r else ''
        print('0x%x %s:%s vtable slot 0x%x size %d align %d; equal bytes %d/%d (rel32 %d)' % (
            r['start'], r['kind'], tail, v['slot'], v['size'], v['align'], same, size, 4 if 'dest' in r else 0))
    for x in top['rejected']:
        rec, why = examine(n, ws, fd, layout, bodies, x['start'], x['kind'])
        assert rec is None and why == x['reason']
        print(hex(x['start']), 'rejected:', why)
    total = sum(r['end'] - r['start'] for r in top['records'])
    print(len(top['records']), 'windows,', total, 'bytes, relocation-qualified;', len(top['rejected']), 'rejected')


if __name__ == '__main__':
    build(sys.argv[2]) if sys.argv[1:2] == ['build'] else verify()
