'''RE-001 #3906: single-method trait-object vtables that foundation code references, compared with rebuilt ones.

The captured binary is read as data and never run. ours.elf is the linked release build of the crate
in crate/ (rustc 1.95.0, ThinLTO, 16 codegen units, serde_core 1.0.229); it is read as data too.
A node vtable is the 32 bytes [drop, size, align, method]. It pairs with the rebuilt vtable of the same
trait, size and alignment when its 24 header bytes are equal, the method word is zero-filled in both,
the only dynamic relocation in the 32 bytes is R_X86_64_RELATIVE at offset 24, and that relocation
points at the start of a registered code window whose label names the same trait (Debug or
serde Expected) and does not say "unmatched". The trait and method identity rest on that window,
not on this rebuild; the rebuild proves the header bytes and the relocation layout.
Default mode recomputes every row and checks records.json, vtables.bin and the data-window shard;
--write regenerates them and refreshes targets.tsv from the foundation data closure.
'''
import argparse
import glob
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/data-windows/foundation-single-slot-vtables.json'
CLOSURE = ROOT / 'research/work-items/RE-001-node115-foundation-data-closure/refs.tsv'
R_RELATIVE = 8
CRATE = 'foundation_single_slot_vtables'
# (trait, size, align) -> rebuilt type, found by the symbol of its method
REBUILT = dict([
    (('Debug', 8, 8), ('&Local', r'4core3fmtRNtCs\w+_30' + CRATE + r'5LocalNtB6_5Debug3fmt')),
    (('Debug', 1, 1), ('bool', r'^_RNvXsf_NtCs\w+_4core3fmtbNtB5_5Debug3fmt$')),
    (('Debug', 16, 8), ('&str', r'4core3fmtReNtB6_5Debug3fmtCs\w+_30' + CRATE + '$')),
    (('Debug', 24, 8), ('L24 ([u64; 3])', CRATE + r'NtB\d_3L24\w+Debug3fmt')),
    (('Debug', 32, 8), ('L32 ([u64; 4])', CRATE + r'NtB\d_3L32\w+Debug3fmt')),
    (('Debug', 56, 8), ('L56 ([u64; 7])', CRATE + r'NtB\d_3L56\w+Debug3fmt')),
    (('Debug', 64, 8), ('L64 ([u64; 8])', CRATE + r'NtB\d_3L64\w+Debug3fmt')),
    (('Debug', 0, 1), ('Local', CRATE + r'NtB\d_5LocalNtNt\w+Debug3fmt')),
    (('Expected', 16, 8), ('&str', r'serde_core\w*2deRe\w*Expected3fmt')),
    (('Expected', 8, 8), ('ExpectedSeq(usize)', CRATE + r'NtB\d_11ExpectedSeq\w+Expected3fmt')),
    (('Expected', 0, 1), ('Zst', CRATE + r'NtB\d_3Zst\w+Expected3fmt')),
])
# Rows whose slot label contradicts the vtable header; left open.
EXCLUDE = dict([(0x63ffe60, 'slot label names core::net AddrParseError (size 1) but the vtable size is 0')])
LABEL = 'dyn %s vtable (null drop, size %d, align %d) whose method starts %s at %s (%s)'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def trait_of(label):
    """The trait a registered slot window label names, or None."""
    if 'unmatched' in label.lower():
        return None
    if re.search(r'Expected|Visitor::expecting', label):
        return 'Expected'
    if re.search(r'Debug|&\S*::fmt\b', label):
        return 'Debug'
    return None


def ours():
    data = (HERE / 'ours.elf').read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']

    def read(va, n):
        s, = [s for s in sections if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']]
        return data[s['sh_offset'] + va - s['sh_addr']:s['sh_offset'] + va - s['sh_addr'] + n]
    dyn = dict((r['r_offset'], (r['r_info_type'], r['r_addend'])) for r in elf.get_section_by_name('.rela.dyn').iter_relocations())
    funcs = dict((f['st_value'], f.name) for f in elf.get_section_by_name('.symtab').iter_symbols() if f['st_info']['type'] == 'STT_FUNC')
    out = dict()
    for key, (name, pattern) in sorted(REBUILT.items()):
        hits = []
        for place, (kind, fn) in sorted(dyn.items()):
            if kind == R_RELATIVE and re.search(pattern, funcs.get(fn, '')):
                va = place - 24
                words = struct.unpack('<4Q', read(va, 32))
                slots = dict((p - va, dyn[p]) for p in range(va, va + 32) if p in dyn)
                if words[1:3] == key[1:] and slots == dict([(24, (R_RELATIVE, fn))]):
                    hits.append(dict(vtable=read(va, 32), va=va, method=funcs[fn], type=name))
        assert len(hits) == 1, (key, len(hits))
        out[key] = hits[0]
    return out


def windows():
    starts = dict()
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(f).read_text(encoding="utf-8")).get('windows', []):
            if w.get('target') == 'node115':
                starts[w['start']] = w
    return starts


def covered():
    spans = []
    index = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    for f in [None] + index['shards']:
        doc = index if f is None else json.loads((ROOT / f).read_text(encoding="utf-8"))
        if f is not None and ROOT / f == SHARD:
            continue
        spans += [(w['address'], w['address'] + w['size']) for w in doc.get('data_windows', []) if w.get('target') == 'node115']
    return spans


def write_targets(img):
    starts, spans = windows(), covered()
    lines = ['vtable\tslot\tslot_window\tcomponent\tdependency\ttrait\tslot_label']
    for row in CLOSURE.read_text(encoding="utf-8").splitlines()[1:]:
        col = row.split('\t')
        ours = col[4].startswith('node115-fdc-single-slot-vtable-')  # already registered by this packet
        if not ours and (col[2] != 'open' or not col[3].startswith('vtable-shaped')):
            continue
        va = int(col[0], 16)
        fn = img.relative.get(va + 24)
        w = starts.get(fn)
        if w is None or any(lo < va + 32 and va < hi for lo, hi in spans):
            continue
        trait = trait_of(w.get('label', ''))
        if trait:
            lines.append('\t'.join([col[0], hex(fn), w['id'], w.get('component') or '', w.get('dependency') or '', trait,
                                    w.get('label', '').replace('\t', ' ')[:160]]))
    (HERE / 'targets.tsv').write_text('\n'.join(lines) + '\n', encoding="utf-8")


def build(img):
    def read(va, n):
        return img.data[img.offset(va):img.offset(va) + n]
    mine = ours()
    keys = sorted(mine)
    blob = b''.join(mine[k]['vtable'] for k in keys)
    rows, refused = [], []
    for line in (HERE / 'targets.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        va_s, slot_s, window, comp, dep, trait, label = line.split('\t')
        va, slot = int(va_s, 16), int(slot_s, 16)
        node = read(va, 32)
        words = struct.unpack('<4Q', node)
        dyn = dict((p - va, img.relative[p]) for p in range(va, va + 32) if p in img.relative)
        key = (trait, words[1], words[2])
        why = None
        if va in EXCLUDE:
            why = EXCLUDE[va]
        elif dyn != dict([(24, slot)]):
            why = 'dynamic relocations %s' % dyn
        elif words[0] != 0 or words[3] != 0:
            why = 'words %s' % (words,)
        elif key not in mine:
            why = 'no rebuilt %s vtable of size %d align %d' % key
        elif node[:24] != mine[key]['vtable'][:24] or mine[key]['vtable'][24:] != bytes(8):
            why = 'header differs'
        if why:
            refused.append((va_s, why))
            continue
        o = mine[key]
        rows.append(dict(
            address=va_s, trait=trait, component=comp, dependency=dep, slot_window=window, slot_label=label,
            slot_target=slot_s, ours_type=o['type'], ours_method=o['method'], ours_vtable=hex(o['va']),
            node_words=list(words), node_dynamic_relocations=dict((str(k), hex(v)) for k, v in dyn.items()),
            header_bytes_equal=True, source_offset=32 * keys.index(key), node_sha256=sha(node),
            ours_sha256=sha(o['vtable']), relocations=[dict(offset=24, width=8, kind=R_RELATIVE, addend=slot)]))
    return rows, refused, blob, [[k[0], k[1], k[2], mine[k]['type'], mine[k]['method']] for k in keys]


def shard(rows):
    out = []
    for i, r in enumerate(rows):
        trait = 'core::fmt::Debug' if r['trait'] == 'Debug' else 'serde_core::de::Expected'
        w = dict(id='node115-fdc-single-slot-vtable-%s' % r['address'][2:], target='node115', component=r['component'])
        if r['dependency']:
            w['dependency'] = r['dependency']
        w.update(
            label=LABEL % (trait, r['node_words'][1], r['node_words'][2], r['slot_window'], r['slot_target'], r['address']),
            section='.data.rel.ro', address=int(r['address'], 16), size=32, target_body_sha256=r['node_sha256'],
            source=dict(path=REL + '/vtables.bin', encoding='binary', offset=r['source_offset'], length=32,
                        body_sha256=r['ours_sha256']),
            source_kind='rustc 1.95.0 compiled vtable of %s (crate in %s/crate); the method word is a zero-filled '
                        'R_X86_64_RELATIVE slot whose addend comes from the #115 .rela.dyn' % (r['ours_type'], REL),
            boundary_basis='Complete single-method %s vtable: null drop, size, align and one fmt slot that starts a '
                           'registered code window naming the trait' % trait,
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['vtables', i, 'relocations']))
        out.append(w)
    return dict(schema_version=1, windows=[], data_windows=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    img = ownership.Image(ownership.TARGET.read_bytes())
    if args.write:
        write_targets(img)
    rows, refused, blob, rebuilt = build(img)
    records = dict(target_sha256=ownership.SHA, issue=3906, ours_elf_sha256=sha((HERE / 'ours.elf').read_bytes()),
                   rebuilt=rebuilt, refused=refused, vtables=rows)
    text = json.dumps(records, indent=1) + '\n'
    doc = json.dumps(shard(rows), indent=1) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(text, encoding="utf-8")
        (HERE / 'vtables.bin').write_bytes(blob)
        SHARD.write_text(doc, encoding="utf-8")
    if (HERE / 'records.json').read_text(encoding="utf-8") != text or (HERE / 'vtables.bin').read_bytes() != blob:
        raise ValueError('records.json or vtables.bin differs from the recomputation')
    if SHARD.read_text(encoding="utf-8") != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', ownership.SHA)
    print('ours.elf', records['ours_elf_sha256'])
    for k in rebuilt:
        print('rebuilt', *k)
    for r in rows:
        print(r['address'], r['slot_target'], '%-8s %-26s' % (r['trait'], r['component'] + ('/' + r['dependency'] if r['dependency'] else '')),
              'words', r['node_words'][:3], 'dyn', r['node_dynamic_relocations'], 'as', r['ours_type'], 'slot', r['slot_window'])
    for va, why in refused:
        print('refused', va, why)
    comps = dict()
    for r in rows:
        comps[r['component']] = comps.get(r['component'], 0) + 1
    print('owners', ' '.join('%s=%d' % kv for kv in sorted(comps.items())))
    print('vtables', len(rows), 'header equal with registered slot', len(rows), 'bytes', 32 * len(rows), 'refused', len(refused))


if __name__ == '__main__':
    main()
