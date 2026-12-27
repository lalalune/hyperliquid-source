"""Register node 115 fmt forwarding thunks of the <&T as fmt::Debug>::fmt shape: load through one or two pointers and tail-jump to the inner fmt.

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
SHARD = 'research/byte-windows/dep-rust-core-ref-fmt-forward.json'
PKT = 'research/work-items/RE-002-node115-core-ref-fmt-forward'
NAMES = [('deref1', '$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt', 8, 4), ('deref2', '$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt', 11, 7)]
CANDIDATES = [(0x14C29F0, 'deref2'), (0x1529570, 'deref1'), (0x15EB1B0, 'deref1'), (0x15EB560, 'deref1'), (0x16C6660, 'deref1'),
              (0x16C6D30, 'deref1'), (0x16CB760, 'deref2'), (0x17A4560, 'deref2'), (0x17A46A0, 'deref1'), (0x24A7480, 'deref1'),
              (0x29AFEC0, 'deref1'), (0x2A8DD40, 'deref1'), (0x2C7CB40, 'deref2'), (0x2CD3E50, 'deref1'),
              (0x4746660, 'deref2'), (0x4D99A40, 'deref2')]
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
    if code[:rel] != src[:rel] or code[rel + 4:] != src[rel + 4:]:
        return None, 'bytes differ from the compiled body outside the rel32'
    dest = a + rel + 4 + struct.unpack('<i', code[rel:rel + 4])[0]
    w = ws.get(dest)
    if w is None or 'fmt' not in w['label']:
        return None, 'jmp target is not a registered fmt window'
    rec = dict(start=a, end=a + size, kind=kind, source_offset=off, dest=dest, dest_id=w['id'], dest_label=w['label'])
    tables = []
    for sl in n.slots.get(a, []):
        drop = 'relocated' if sl - 24 in n.relocated else n.word(sl - 24)
        tables.append(dict(slot=sl, vtable=sl - 24, drop=drop, size=n.word(sl - 16), align=n.word(sl - 8)))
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
        (s,) = [s for s in syms if name in s.name and s['st_size'] == size]
        sec = elf.get_section(s['st_shndx'])
        code = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
        assert len(code) == size, (kind, code)
        rela = elf.get_section_by_name('.rela' + sec.name)
        rs = []
        if rela is not None:
            symtab = elf.get_section(rela['sh_link'])
            rs = [dict(offset=r['r_offset'] - s['st_value'], width=4, kind=r['r_info_type'], addend=r['r_addend'],
                       symbol=elf.get_section(symtab.get_symbol(r['r_info_sym'])['st_shndx']).name) for r in rela.iter_relocations()]
        assert [(x['offset'], x['kind']) for x in rs] == [(rel, 4)] and 'core..fmt..Debug' in rs[0]['symbol'], rs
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
        how = 'one pointer' if r['kind'] == 'deref1' else 'two pointers'
        held = ', first method of %d vtable(s) at %s' % (len(r['vtables']), ' '.join('0x%x' % v['vtable'] for v in r['vtables'])) if r['vtables'] else ', not held by a vtable'
        label = ('core <&T as fmt::Debug>::fmt shape: loads through %s and tail-jumps to the fmt at 0x%x (%s)%s (0x%x)'
                 % (how, r['dest'], r['dest_id'], held, r['start']))
        kind = 'rustc 1.95.0 ET_REL rebuild (<&T as Debug>::fmt and <&&T as Debug>::fmt, packet reffmt.rs)'
        o, size, _ = layout[r['kind']]
        shard.append(dict(id='node115-core-ref-fmt-forward-%x' % r['start'], component=ws[r['dest']].get('component') or 'foundation', dependency='rust-core', target='node115',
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
        assert rec is not None and rec['dest'] == r['dest'] and rec['vtables'] == r['vtables'], (hex(r['start']), why)
        o, size, rel = layout[r['kind']]
        t = n.code(r['start'], size)
        assert sha(t) == r['target_body_sha256']
        w = packet_row(shard[r['start']], HERE.name)  # as this packet registered it
        assert w['end'] == r['end'] and w['source']['offset'] == o and w['source']['body_sha256'] == sha(bodies[o:o + size])
        assert w['relocations']['pointer'] == ['records', i, 'relocations']
        same = sum(a == b for a, b in zip(t, bodies[o:o + size]))
        vts = ' '.join('0x%x(drop %s size %d align %d)' % (v['vtable'], v['drop'], v['size'], v['align']) for v in r['vtables']) or 'none'
        print('0x%x %s: jmp 0x%x (%s); vtables %s; equal bytes %d/%d (rel32 4)' % (r['start'], r['kind'], r['dest'], r['dest_id'], vts, same, size))
    for x in top['rejected']:
        rec, why = examine(n, ws, fd, layout, bodies, x['start'], x['kind'])
        assert rec is None and why == x['reason']
        print(hex(x['start']), 'rejected:', why)
    total = sum(r['end'] - r['start'] for r in top['records'])
    print(len(top['records']), 'windows,', total, 'bytes, relocation-qualified;', len(top['rejected']), 'rejected')


if __name__ == '__main__':
    build(sys.argv[2]) if sys.argv[1:2] == ['build'] else verify()
