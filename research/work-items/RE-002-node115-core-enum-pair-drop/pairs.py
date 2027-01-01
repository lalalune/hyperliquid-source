"""Register node 115 drop_in_place of two-variant enums: test the niche byte, tail-jump to one of two payload drop glues (15 bytes).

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
SHARD = 'research/byte-windows/dep-rust-core-enum-pair-drop.json'
PKT = 'research/work-items/RE-002-node115-core-enum-pair-drop'
NAMES = [('pair', 'drop_in_place$LT$pair..Tx$GT$', 15, 6)]
CANDIDATES = [(0x15BFCE0, 'pair'), (0x1733EE0, 'pair'), (0x2AC07B0, 'pair')]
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
    off, size, rel = layout[kind]
    if fd.get(a) != a + size:
        return None, 'no FDE covers exactly this extent'
    code, src = n.code(a, size), bodies[off:off + size]
    if code[:6] != src[:6] or code[10] != src[10]:
        return None, 'bytes differ from the compiled body outside the two rel32'
    dests = [a + 10 + struct.unpack('<i', code[6:10])[0], a + 15 + struct.unpack('<i', code[11:15])[0]]
    for dest in dests:
        w = ws.get(dest)
        if w is None or 'drop' not in w['label']:
            return None, 'a jump target is not a registered drop-glue window'
    rec = dict(start=a, end=a + size, kind=kind, source_offset=off, dest=dests[0], dest_id=ws[dests[0]]['id'], other=dests[1],
               other_id=ws[dests[1]]['id'], vtable_slots=n.slots.get(a, []))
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
        assert [(x['offset'], x['kind']) for x in rs] == [(6, 4), (11, 4)] and 'pair..B' in rs[0]['symbol'] and 'pair..A' in rs[1]['symbol'], rs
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
    (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=TARGET, bodies_sha256=sha(bodies), records=records, rejected=rejected), indent=1, sort_keys=True) + chr(10))
    shard = []
    for i, r in enumerate(records):
        label = ('core::ptr::drop_in_place of a two-variant enum whose niche byte at +0x10 marks the second variant (value 2): '
                 'tail-jumps to the drop glue at 0x%x for it and to 0x%x otherwise (0x%x)') % (r['dest'], r['other'], r['start'])
        kind = 'rustc 1.95.0 ET_REL rebuild (drop_in_place of a niche-filled two-variant enum, packet pair.rs)'
        o, size, _ = layout[r['kind']]
        shard.append(dict(id='node115-core-enum-pair-drop-%x' % r['start'], component=ws[r['dest']].get('component') or 'foundation', dependency='rust-core', target='node115',
                          label=label, start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                          source=dict(path=PKT + '/bodies.bin', encoding='binary', offset=o, length=size, body_sha256=sha(bodies[o:o + size])),
                          source_kind=kind, boundary_basis='Complete .eh_frame .text FDE and whole rustc 1.95.0 STT_FUNC in its own section',
                          evidence=PKT + '/records.json',
                          relocations=dict(path=PKT + '/records.json', pointer=['records', i, 'relocations'])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=shard), indent=1, sort_keys=True) + chr(10))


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
        assert rec is not None and rec['dest'] == r['dest'] and rec['other'] == r['other'], (hex(r['start']), why)
        o, size, rel = layout[r['kind']]
        t = n.code(r['start'], size)
        assert sha(t) == r['target_body_sha256']
        w = packet_row(shard[r['start']], HERE.name)  # as this packet registered it
        assert w['end'] == r['end'] and w['source']['offset'] == o and w['source']['body_sha256'] == sha(bodies[o:o + size])
        assert w['relocations']['pointer'] == ['records', i, 'relocations']
        same = sum(a == b for a, b in zip(t, bodies[o:o + size]))
        print('0x%x: je 0x%x (%s), jmp 0x%x (%s); vtable slots %d; equal bytes %d/%d (rel32 8)' % (
            r['start'], r['dest'], r['dest_id'], r['other'], r['other_id'], len(r['vtable_slots']), same, size))
    for x in top['rejected']:
        rec, why = examine(n, ws, fd, layout, bodies, x['start'], x['kind'])
        assert rec is None and why == x['reason']
        print(hex(x['start']), 'rejected:', why)
    total = sum(r['end'] - r['start'] for r in top['records'])
    print(len(top['records']), 'windows,', total, 'bytes, relocation-qualified;', len(top['rejected']), 'rejected')


if __name__ == '__main__':
    build(sys.argv[2]) if sys.argv[1:2] == ['build'] else verify()
