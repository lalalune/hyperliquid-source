'''Compare the single-method fmt trait-object vtables of the l1-shared types Round, Decibps and ConsensusTxHash in node #115
.data.rel.ro (issue 3914) with the vtables rustc 1.95.0 emits for the same Self types.

A vtable is 32 bytes: null drop, size, align, and one fmt word that #115 fills through an R_X86_64_RELATIVE slot.
The header bytes do not tell Debug from Display; the slot owner is the registered window at the addend.

  fmtvt.py --build DIR     compile probe.rs into DIR/probe.o and copy it here
  fmtvt.py --write         recompute records.json, probe.bin and the data-window shard
  fmtvt.py                 check everything against #115 (default)
The capture is read as data and never run.
'''
import argparse, hashlib, io, json, re, shutil, struct, subprocess, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = 'research/work-items/RE-001-i3914-l1-shared-fmt-vtables'
SHARD = 'research/data-windows/fp-l1-shared-fmt-vtables.json'
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TYPES = {'Round': 'u64', 'Decibps': 'u64', 'ConsensusTxHash': '[u8; 32]'}
NL = chr(10)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def node():
    data = NODE.read_bytes()
    if sha(data) != SHA:
        raise ValueError('target digest')
    elf = ELFFile(io.BytesIO(data))
    secs = [s for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']
    rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8}
    ro = elf.get_section_by_name('.data.rel.ro')

    def read(va, n):
        s, = [s for s in secs if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']]
        return data[s['sh_offset'] + va - s['sh_addr']:s['sh_offset'] + va - s['sh_addr'] + n]
    return read, rel, (ro['sh_addr'], ro['sh_addr'] + ro['sh_size'])


def registry():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    code = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    data = byte_progress.load_registry(ROOT).get('data_windows', []) +         byte_progress.load_registry(ROOT, 'research/data-windows.json').get('data_windows', [])
    return code, [w for w in data if w.get('target') == 'node115']


def probe_source():
    lines = ['//! Probe: fmt trait-object vtables of the l1-shared types Round, Decibps and ConsensusTxHash (issue 3914).',
             'use core::fmt::Debug;', '']
    for t in TYPES:
        lines += [chr(35) + '[derive(Debug)]', 'pub struct %s(pub %s);' % (t, TYPES[t]), '',
                  chr(35) + '[inline(never)]', 'pub fn dyn_%s(x: &%s) -> &dyn Debug { x }' % (t.lower(), t), '',
                  chr(35) + '[inline(never)]', 'pub fn dyn_ref_%s<%sa>(x: &%sa &%sa %s) -> &%sa dyn Debug { x }'
                  % (t.lower(), chr(39), chr(39), chr(39), t, chr(39)), '']
    return NL.join(lines)


def build(directory):
    directory.mkdir(parents=True, exist_ok=False)
    (directory / 'probe.rs').write_text(probe_source())
    subprocess.run(['rustc', '+1.95.0', '--edition', '2021', '--crate-type', 'lib', '-C', 'opt-level=3',
                    '-C', 'codegen-units=1', '-C', 'symbol-mangling-version=v0', '--emit', 'obj', '-o', str(directory / 'probe.o'),
                    str(directory / 'probe.rs')], check=True)
    shutil.copy(directory / 'probe.rs', HERE / 'probe.rs')
    shutil.copy(directory / 'probe.o', HERE / 'probe.o')


def probe_vtables():
    """Self type -> probe vtable bytes, for the 32-byte vtables whose one R_X86_64_64 at offset 24 names a fmt of
    Round, Decibps or ConsensusTxHash, or a reference to one (v0 symbols)."""
    elf = ELFFile(open(HERE / 'probe.o', 'rb'))
    syms = elf.get_section_by_name('.symtab')
    out = {}
    for sec in elf.iter_sections():
        if not sec.name.startswith('.rela.data.rel.ro'):
            continue
        tgt = elf.get_section(sec['sh_info'])
        rels = list(sec.iter_relocations())
        if tgt['sh_size'] != 32 or len(rels) != 1 or (rels[0]['r_offset'], rels[0]['r_info_type'], rels[0]['r_addend']) != (24, 1, 0):
            continue
        sy = syms.get_symbol(rels[0]['r_info_sym'])
        name = elf.get_section(sy['st_shndx']).name if sy['st_info']['type'] == 'STT_SECTION' else sy.name
        ref = re.search(r'core3fmtRNtCs[0-9A-Za-z]+_5probe[0-9]+(Round|Decibps|ConsensusTxHash)NtB', name)
        own = re.search(r'_5probeNtB[0-9a-z]*_[0-9]+(Round|Decibps|ConsensusTxHash)NtNt', name)
        if bool(ref) == bool(own):
            continue
        self_ty = ('&' + ref[1]) if ref else own[1]
        if self_ty in out:
            raise ValueError('two probe vtables for ' + self_ty)
        out[self_ty] = dict(symbol=name.split('.text.', 1)[-1], section=tgt.name, bytes=tgt.data())
    return out


def self_type(label):
    if label.startswith('<&Round as Debug>::fmt'):
        return '&Round'
    if label.startswith('Round::fmt@'):
        return 'Round'
    if label.startswith('<&ConsensusTxHash as Debug>::fmt'):
        return '&ConsensusTxHash'
    if label.startswith('ConsensusTxHash::fmt@'):
        return 'ConsensusTxHash'
    if label.startswith('l1-shared decibps_ref_fmt_'):
        return '&Decibps'
    if label.startswith('l1-shared decibps_fmt_'):
        return 'Decibps'
    return None


def compute():
    read, rel, (lo, hi) = node()
    code, data = registry()
    covered = [(w['address'], w['address'] + w['size']) for w in data if not w['id'].startswith('node115-l1-shared-fmt-vtable-')]
    probe = probe_vtables()
    blob, order = b'', {}
    for t in sorted(probe):
        order[t] = len(blob)
        blob += probe[t]['bytes']
    rows, skipped = [], []
    for place, fn in sorted(rel.items()):
        va = place - 24
        w = code.get(fn)
        if not lo <= place < hi or not w or w['component'] != 'l1-shared' or w.get('dependency'):
            continue
        if any(a <= va < b or a < va + 32 <= b for a, b in covered):
            continue
        t = self_type(w['label'])
        words = struct.unpack('<4Q', read(va, 32))
        others = [p for p in range(va, va + 24) if p in rel]
        if t is None or others or words[0] or words[3]:
            skipped.append(dict(address=hex(va), slot=hex(fn), slot_window=w['id'], slot_label=w['label']))
            continue
        body = read(va, 32)
        rows.append(dict(address=hex(va), self_type=t, slot=hex(fn), slot_window=w['id'], slot_label=w['label'],
                         node_words=list(words), probe_symbol=probe[t]['symbol'], source_offset=order[t],
                         target_body_sha256=sha(body), source_body_sha256=sha(probe[t]['bytes']),
                         raw_equal=body == probe[t]['bytes'],
                         relocations=[dict(offset=24, width=8, kind=8, addend=fn)]))
    return rows, skipped, blob


def shard(rows):
    out = []
    for i, r in enumerate(rows):
        va = int(r['address'], 16)
        out.append(dict(
            id='node115-l1-shared-fmt-vtable-%x' % va, target='node115', component='l1-shared',
            label='single-method fmt vtable, Self %s (size %d, align %d, no drop), slot %s (%#x)' % (r['self_type'], r['node_words'][1], r['node_words'][2], r['slot'], va),
            section='.data.rel.ro', address=va, size=32, target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=32,
                        body_sha256=r['source_body_sha256']),
            source_kind='rustc 1.95.0 compiled vtable in probe.o (opt-level 3, v0 symbols); the fmt word is a zero-filled R_X86_64_RELATIVE slot whose addend comes from #115 .rela.dyn',
            boundary_basis='Complete 32-byte trait-object vtable (null drop, size, align, fmt); the fmt word points at the start of a registered first-party l1-shared code window',
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['vtables', i, 'relocations'])))
    return dict(schema_version=1, windows=[], data_windows=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.build:
        return build(args.build.resolve())
    rows, skipped, blob = compute()
    records = dict(target_sha256=SHA, issue=3914, probe_o_sha256=sha((HERE / 'probe.o').read_bytes()),
                   probe_sha256=sha(blob), vtables=rows, skipped=skipped)
    text = json.dumps(records, indent=1, sort_keys=True) + NL
    doc = json.dumps(shard(rows), separators=(',', ':'), sort_keys=True) + NL
    if args.write:
        (HERE / 'records.json').write_text(text)
        (HERE / 'probe.bin').write_bytes(blob)
        (ROOT / SHARD).write_text(doc)
        path = ROOT / 'research/data-windows.json'
        reg = json.loads(path.read_text())
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        for name in ('probe.bin', 'records.json'):
            reg['evidence_sha256'][REL + '/' + name] = sha((HERE / name).read_bytes())
        path.write_text(json.dumps(reg, indent=2, sort_keys=True) + NL)
    if (HERE / 'records.json').read_text() != text or (HERE / 'probe.bin').read_bytes() != blob:
        raise ValueError('records.json or probe.bin differs from the recomputation')
    if (ROOT / SHARD).read_text() != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', SHA)
    print('probe.o', records['probe_o_sha256'], 'probe vtables', len(blob) // 32)
    for r in rows:
        print(r['address'], '%-9s' % r['self_type'], 'words', r['node_words'][:3], 'slot', r['slot'], r['slot_window'],
              'raw_equal', r['raw_equal'])
    for r in skipped:
        print('skipped', r['address'], 'slot', r['slot'], r['slot_label'][:60])
    good = sum(r['raw_equal'] for r in rows)
    print('vtables', len(rows), 'raw-equal', good, 'bytes', 32 * len(rows), 'skipped', len(skipped))
    if good != len(rows):
        raise ValueError('a vtable differs')
    return good


if __name__ == '__main__':
    main()
