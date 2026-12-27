"""Register node 115 drop_in_place guards of futures Map-like enums: test the niche tag, tail-jump to the payload drop glue, else ret.

build OBJECT   extract the compiled bodies from the object made by build.sh, select the node candidates and write records.json and the shard
verify         recheck bodies.bin, records.json and the window shard against the authenticated node
A node candidate is selected only when (1) one .eh_frame FDE covers exactly its extent, (2) its bytes equal the compiled body outside
the jmp rel32, (3) an R_X86_64_RELATIVE slot holds its address and the two following words read as a vtable size and alignment, and
(4) the conditional jump lands on the start of a registered window whose label names drop glue.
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
SHARD = 'research/byte-windows/dep-rust-core-futures-map-drop-guards.json'
PKT = 'research/work-items/RE-002-node115-futures-map-drop-guards'
NAMES = [('tag2', 'drop_in_place$LT$guards..Map$LT$guards..Map$LT$guards..Three', 10, 5),
         ('tag8', 'drop_in_place$LT$guards..Map$LT$guards..Map$LT$guards..Nine', 10, 5),
         ('byte68', 'drop_in_place$LT$guards..Map$LT$guards..Flagged', 11, 6)]
PAYLOAD = dict(tag2='guards..Three', tag8='guards..Nine', byte68='guards..Flagged')
CANDIDATES = [(0x15DFB30, 'tag2'), (0x2DFA580, 'tag2'), (0x2ABE9D0, 'tag2'), (0x1731270, 'tag8'), (0x15DDFF0, 'byte68'), (0x2AB3EA0, 'byte68')]
UNREGISTERED = 'conditional jump target is not a registered drop-glue window'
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


# Records whose first vtable method had no registered window when records.json was written.
UNOWNED_FIRST = {0x1731270, 0x15DDFF0}


def same_tables(recorded, found, unowned):
    """Equal vtable slots, sizes, alignments and first methods. A first method that no window covered when the record
    was written may be registered since; a recorded owner must stay."""
    def bare(tables):
        return [{k: v for k, v in t.items() if k not in ('first_method_id', 'first_method_component')} for t in tables]
    return bare(recorded) == bare(found) and all(
        (unowned and a['first_method_id'] is None and a['first_method_component'] is None) or (a['first_method_id'], a['first_method_component'])
        == (b['first_method_id'], b['first_method_component']) for a, b in zip(recorded, found))


def fdes(n):
    return {f['start']: f['end'] for f in fde_extents.eh_frame_records(n.data)[1]}


def examine(n, ws, fd, layout, bodies, a, kind):
    off, size, rel = layout[kind]
    if fd.get(a) != a + size:
        return None, 'no FDE covers exactly this extent'
    code, src = n.code(a, size), bodies[off:off + size]
    if code[:rel] != src[:rel] or code[rel + 4:] != src[rel + 4:]:
        return None, 'bytes differ from the compiled body outside the rel32'
    dest = a + rel + 4 + struct.unpack('<i', code[rel:rel + 4])[0]
    w = ws.get(dest)
    if w is None or 'drop' not in w['label']:
        return None, UNREGISTERED
    rec = dict(start=a, end=a + size, kind=kind, source_offset=off, dest=dest, dest_id=w['id'], dest_label=w['label'])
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
    for kind, _, size, rel in NAMES:
        layout[kind] = (off, size, rel)
        off += size
    return layout


def build(obj):
    elf = ELFFile(open(obj, 'rb'))
    syms = [s for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type'] == 'STT_FUNC']
    bodies, relocs = bytearray(), {}
    for kind, name, size, rel in NAMES:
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
        assert [(x['offset'], x['kind']) for x in rs] == [(rel, 4)] and ('drop_in_place$LT$' + PAYLOAD[kind] + '$GT$') in rs[0]['symbol'], rs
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
        o, size, _ = layout[kind]
        rec.update(source_body_sha256=sha(bodies[o:o + size]), target_body_sha256=sha(n.code(a, size)), relocations=relocs[kind])
        records.append(rec)
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(bodies), records=records, rejected=rejected), indent=1) + chr(10))
    shard = []
    for i, r in enumerate(records):
        v = r['vtables'][0]
        where = 'drop slot of the vtable at 0x%x, size %d, align %d' % (v['slot'], v['size'], v['align'])
        test = {'tag2': 'its u32 tag at +0 is at most 2', 'tag8': 'its u32 tag at +0 is at most 8', 'byte68': 'the niche byte at +0x68 is not 2'}[r['kind']]
        label = ('core::ptr::drop_in_place of an enum over a niche-carrying payload, futures Map shape (%s): when %s it tail-jumps to the payload drop glue at 0x%x, '
                 'otherwise the value is Complete and nothing is dropped (0x%x)') % (where, test, r['dest'], r['start'])
        kind = 'rustc 1.95.0 ET_REL rebuild (drop_in_place of a Map enum over a niche-carrying future, packet guards.rs)'
        o, size, _ = layout[r['kind']]
        shard.append(dict(id='node115-futures-map-drop-guard-%x' % r['start'], component=v['first_method_component'] or 'foundation', dependency='rust-core', target='node115',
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
        assert rec is not None and rec['dest'] == r['dest'] and same_tables(
            r['vtables'], rec['vtables'], r['start'] in UNOWNED_FIRST), (hex(r['start']), why)
        o, size, rel = layout[r['kind']]
        t = n.code(r['start'], size)
        assert sha(t) == r['target_body_sha256']
        w = packet_row(shard[r['start']], HERE.name)  # as this packet registered it
        assert w['end'] == r['end'] and w['source']['offset'] == o and w['source']['body_sha256'] == sha(bodies[o:o + size])
        assert w['relocations']['pointer'] == ['records', i, 'relocations']
        v = r['vtables'][0]
        same = sum(a == b for a, b in zip(t, bodies[o:o + size]))
        tail = ' j 0x%x (%s);' % (r['dest'], r['dest_id'])
        print('0x%x %s:%s vtable slot 0x%x size %d align %d; equal bytes %d/%d (rel32 %d)' % (
            r['start'], r['kind'], tail, v['slot'], v['size'], v['align'], same, size, 4))
    for x in top['rejected']:
        rec, why = examine(n, ws, fd, layout, bodies, x['start'], x['kind'])
        if rec is not None and x['reason'] == UNREGISTERED:
            # Only the registry changed: the jump target has a drop-glue window now. The candidate stays unregistered here.
            print(hex(x['start']), 'rejected:', x['reason'], '(registered since: %s)' % rec['dest_id'])
            continue
        assert rec is None and why == x['reason'], (hex(x['start']), why)
        print(hex(x['start']), 'rejected:', why)
    total = sum(r['end'] - r['start'] for r in top['records'])
    print(len(top['records']), 'windows,', total, 'bytes, relocation-qualified;', len(top['rejected']), 'rejected')


if __name__ == '__main__':
    build(sys.argv[2]) if sys.argv[1:2] == ['build'] else verify()
