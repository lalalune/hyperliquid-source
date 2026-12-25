'''RE-006 #3915: compare the dyn serde::de::Expected vtables of orderbook visitors with rebuilt ones.

The captured binary is read as data and never run. ours.elf is the linked release build of the
crate in crate/ (cargo build --release, rustc 1.95.0, ThinLTO, serde_core 1.0.229); it is read as
data too. The rip-relative displacement of the string in each fmt body (bytes 14..18) is the only
masked code field. Default mode recomputes every
row and checks records.json, vtables.bin and the data-window shard; --write regenerates them.
'''
import argparse
import csv
import hashlib
import io
import json
import re
import struct

import capstone
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/data-windows/fp-orderbook-expected-vtables.json'
R_X86_64_64, R_X86_64_PC32, R_RELATIVE = 1, 2, 8
REGISTERED = ('orderbook', 'action-wire', 'foundation', 'assets')  # slot window owners whose vtables this packet registers
# vtables that another lane registered first (node115-core-ref-debug-vtable-<address> and one l1-shared window): left to that lane.
ELSEWHERE = ('0x642d938', '0x642fd00', '0x64335f0', '0x6452880', '0x64a1aa0', '0x64a3858',
             '0x64b6c60')  # last: &Vec<SubBuilder>, registered as node115-l1-shared-builder-64b6c60
LABELS = {'Expected': '<%sVisitor as serde_core::de::Expected> vtable (%s)', 'Debug': '<%s as core::fmt::Debug> vtable (%s)'}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def shape(body, va, read):
    """Masked rip-relative displacements and outside call/jmp rel32 fields, the texts the body loads with a
    length in edx, and the outside call targets in order."""
    mask, targets, length, calls, tables, last_lea = set(), [], None, [], [], {}
    for i in CS.disasm(body, va):
        if i.disp_offset and 'rip' in i.op_str:
            mask |= set(range(i.address - va + i.disp_offset, i.address - va + i.disp_offset + i.disp_size))
            if i.mnemonic == 'lea':
                targets.append(i.address + i.size + i.disp)
                last_lea[i.op_str.split(',')[0]] = targets[-1]
        jump = re.fullmatch(r'\w+, dword ptr \[(\w+) \+ \w+\*4\]', i.op_str)
        if i.mnemonic == 'movsxd' and jump and jump[1] in last_lea:
            tables.append(last_lea[jump[1]])
        if i.mnemonic in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', i.op_str):
            to = int(i.op_str, 16)
            if not va <= to < va + len(body):
                mask |= set(range(i.address - va + i.size - 4, i.address - va + i.size))
                calls.append(to)
        if i.mnemonic == 'mov' and re.fullmatch(r'edx, (0x[0-9a-f]+|[0-9]+)', i.op_str):
            length = int(i.op_str.split(', ')[1], 0)
    if length is None or not targets:
        return None
    texts = []
    for t in targets:
        if t not in tables:
            texts.append(read(t, length))
            continue
        entries = []
        while len(entries) < 64:
            to = t + struct.unpack('<i', read(t + 4 * len(entries), 4))[0]
            if not va <= to < va + len(body):
                break
            entries.append(to - va)
        texts.append(b'jump table ' + ','.join(map(str, entries)).encode())
    return mask, texts, calls


def masked(body, va):
    """Masked rip-relative displacements and outside call/jmp rel32 fields, and the outside call targets (drop slots)."""
    mask, calls = set(), []
    for i in CS.disasm(body, va):
        if i.disp_offset and 'rip' in i.op_str:
            mask |= set(range(i.address - va + i.disp_offset, i.address - va + i.disp_offset + i.disp_size))
        if i.mnemonic in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', i.op_str):
            to = int(i.op_str, 16)
            if not va <= to < va + len(body):
                mask |= set(range(i.address - va + i.size - 4, i.address - va + i.size))
                calls.append(to)
    return mask, calls


def ref_texts(body, va, read, relative, lengths):
    """For each rip-relative lea of the body that addresses a vtable (a RELATIVE word at +24), the texts its slot
    function loads (read for lengths[k] bytes, the rebuilt slot length); None for other leas."""
    out, k = [], 0
    for i in CS.disasm(body, va):
        if i.mnemonic == 'lea' and i.disp_offset and 'rip' in i.op_str:
            t = i.address + i.size + i.disp
            fn = relative(t + 24)
            if fn is None or k >= len(lengths) or lengths[k] is None:
                out.append(None)
            else:
                got = shape(read(fn, lengths[k]), fn, read)
                out.append(got[1] if got else b'no texts')
            k += 1
    return out


def str_refs(body, va, read, relative):
    """Texts of the &str objects (a RELATIVE word to the text, then a length below 64) that rip-relative leas address."""
    out = []
    for i in CS.disasm(body, va):
        if i.mnemonic == 'lea' and i.disp_offset and 'rip' in i.op_str:
            t = i.address + i.size + i.disp
            text = relative(t)
            n = struct.unpack('<Q', read(t + 8, 8))[0] if text is not None else 0
            if text is not None and 0 < n < 64:
                out.append(read(text, n))
    return out


def ours():
    """Every single-method vtable of ours.elf whose slot is an Expected::fmt or Debug::fmt of the crate."""
    data = (HERE / 'ours.elf').read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s['sh_addr'] and s['sh_type'] != 'SHT_NOBITS']

    def read(va, n):
        s, = [s for s in sections if s['sh_addr'] <= va < s['sh_addr'] + s['sh_size']]
        return data[s['sh_offset'] + va - s['sh_addr']:s['sh_offset'] + va - s['sh_addr'] + n]
    dyn = {}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        assert r['r_offset'] not in dyn
        dyn[r['r_offset']] = (r['r_info_type'], r['r_addend'])
    funcs = {f['st_value']: f for f in elf.get_section_by_name('.symtab').iter_symbols() if f['st_info']['type'] == 'STT_FUNC'}
    out = []
    for place, (kind, fn) in sorted(dyn.items()):
        name = funcs[fn].name if fn in funcs else ''
        trait = re.search(r'19ob_expected_vtables.*(Expected|Debug)3fmt', name)
        if kind != R_RELATIVE or not trait:
            continue
        va = place - 24
        slots = {p - va: dyn[p] for p in range(va, va + 32) if p in dyn}
        drop = slots.pop(0, None)
        assert slots == {24: (R_RELATIVE, fn)} and (drop is None or drop[0] == R_RELATIVE), hex(va)
        drop_fn = drop[1] if drop else None
        drop_body = read(drop_fn, funcs[drop_fn]['st_size']) if drop else None
        body = read(fn, funcs[fn]['st_size'])
        mask, texts, calls = shape(body, fn, read)
        callees = [read(c, funcs[c]['st_size']) for c in calls]
        callee_texts = []
        for c, b in zip(calls, callees):
            got = shape(b, c, read)
            callee_texts.append([t.decode(errors='replace') for t in got[1]] if got else None)
        lengths = []
        for i in CS.disasm(body, fn):
            if i.mnemonic == 'lea' and i.disp_offset and 'rip' in i.op_str:
                slot = dyn.get(i.address + i.size + i.disp + 24)
                crate = slot and slot[0] == R_RELATIVE and slot[1] in funcs and '19ob_expected_vtables' in funcs[slot[1]].name
                lengths.append(funcs[slot[1]]['st_size'] if crate else None)  # only slots that are crate functions
        refs = ref_texts(body, fn, read, lambda p: dyn[p][1] if p in dyn and dyn[p][0] == R_RELATIVE else None, lengths)
        strs = str_refs(body, fn, read, lambda p: dyn[p][1] if p in dyn and dyn[p][0] == R_RELATIVE else None)
        out.append(dict(vtable=read(va, 32), vtable_va=va, strs=strs, ref_lengths=lengths, refs=refs, fmt=name, trait=trait[1], body=body, mask=mask, texts=texts,
                        callees=callees, callee_names=[funcs[c].name for c in calls], callee_texts=callee_texts,
                        drop=drop_body, drop_name=funcs[drop_fn].name if drop else None,
                        drop_mask=masked(drop_body, drop_fn)[0] if drop else None))
    return out


# Vtables with an orderbook slot window that no inventoried orderbook function loads: (vtable, drop, method).
# 0x64b6be0 is the reduce_only_oids field vtable of the exchange-owned UserState Debug bodies 0x5941020 and
# 0x5941850 (lea at 0x594108e and 0x59418be, found by a rip-relative lea scan of .text; see the README).
# 0x6424690/0x64264f0 (struct Half) and 0x6425e10/0x6426cf0 (struct TwapTracker) left data.tsv in run 17: the
# serde_json readers that load them (0x1e53e00, 0x1f47e20, 0x1f14f70, 0x1f7ae10) are registered foundation /
# vendored-crates, so the ownership inventory no longer names them. Their slots are orderbook Expected windows.
EXTRA = [(0x64b6be0, 0x5958370, 0x582bcf0), (0x6424690, None, 0x24205f0), (0x64264f0, None, 0x24205f0),
         (0x6425e10, None, 0x2d4a300), (0x6426cf0, None, 0x2d4a300)]


def node_rows(img):
    """Vtables of data.tsv with one method (null or non-null drop word)."""
    def read(va, n):
        return img.data[img.offset(va):img.offset(va) + n]
    out = []
    with (HERE.parent / 'RE-006-i3915-orderbook-data-inventory/data.tsv').open() as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            if row['kind'] != 'vtable' or len(row['methods'].split(',')) != 1:
                continue
            drop = None if row['drop'] in ('0', '-') else int(row['drop'], 16)
            out.append(dict(va=int(row['address'], 16), fn=int(row['methods'], 16), drop=drop, read=read))
    for va, drop, fn in EXTRA:
        assert va not in {r['va'] for r in out}, hex(va)
        out.append(dict(va=va, fn=fn, drop=drop, read=read))
    return out


def type_name(sym):
    """The crate type a Debug::fmt symbol implements, with & for the core impl of &T."""
    m = re.search(r'19ob_expected_vtables(?:NtB[0-9a-zA-Z]*_)?(\d+)', sym)
    name = sym[m.end():m.end() + int(m[1])]
    if name == 'mkt':  # mkt::Px<M> / mkt::Sz<M>: the type, then its market argument
        rest = sym[m.end() + 3:]
        n = re.match(r'(?:INtB[0-9a-zA-Z]*_)?(\d+)', rest)
        name = '%s<%s>' % (rest[n.end():n.end() + int(n[1])], re.search(r'Perp|Spot', rest[n.end():])[0])
    head = sym[:m.start()]
    for marker, generic in (('8VecDeque', 'VecDeque'), ('3Vec', 'Vec'), ('6option6Option', 'Option'), ('6Option', 'Option')):
        if marker in head:
            name = '%s<%s>' % (generic, name)
            break
    return ('&' if '4core3fmtR' in head else '') + name


def registered_slots():
    """node115 code windows by start: (id, component)."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    out = {}
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            out.setdefault(w['start'], (w['id'], w['component'], w.get('dependency')))
    return out


SLOTS = registered_slots()


def compare_callees(r, o):
    """Each outside callee of the node slot against the rebuilt one: bytes outside masked fields, and loaded texts."""
    node_calls = shape(r['read'](r['fn'], len(o['body'])), r['fn'], r['read'])[2]
    callees = []
    for to, theirs, sym in zip(node_calls, o['callees'], o['callee_names']):
        body = r['read'](to, len(theirs))
        got = shape(body, to, r['read'])
        want = shape(theirs, 0, lambda va, n: bytes(n))
        m = want[0] if want else set()
        callees.append(dict(node=hex(to), ours=sym, ours_length=len(theirs),
                            equal_outside_relocation=bool(got) == bool(want) and (not got or got[0] == m) and
                            all(a == b for i, (a, b) in enumerate(zip(body, theirs)) if i not in m),
                            texts=[t.decode(errors='replace') for t in got[1]] if got else None))
    return callees


def build():
    """Pair each node vtable with the rebuilt one whose bytes, slot body and texts are equal."""
    img = ownership.Image(ownership.TARGET.read_bytes())
    mine = ours()
    blob = b''.join(o['vtable'] for o in mine)
    rows = []
    for r in node_rows(img):
        node = r['read'](r['va'], 32)
        dyn = {p - r['va']: img.relative[p] for p in range(r['va'], r['va'] + 32) if p in img.relative}
        hits = []
        for k, o in enumerate(mine):
            body = r['read'](r['fn'], len(o['body']))
            got = shape(body, r['fn'], r['read'])
            if node != o['vtable'] or not got or got[1] != o['texts'] or got[0] != o['mask'] or len(got[2]) != len(o['callees']):
                continue
            if (r['drop'] is None) != (o['drop'] is None):
                continue
            if r['drop'] is not None:
                drop = r['read'](r['drop'], len(o['drop']))
                if masked(drop, r['drop'])[0] != o['drop_mask'] or \
                        any(a != b for i, (a, b) in enumerate(zip(drop, o['drop'])) if i not in o['drop_mask']):
                    continue
            if any(a != b for i, (a, b) in enumerate(zip(body, o['body'])) if i not in o['mask']):
                continue
            if all(c['equal_outside_relocation'] and c['texts'] == t for c, t in zip(compare_callees(r, o), o['callee_texts'])):
                hits.append(k)
        if not hits:
            continue
        refs_equal = {h: ref_texts(r['read'](r['fn'], len(mine[h]['body'])), r['fn'], r['read'], img.relative.get,
                                   mine[h]['ref_lengths']) == mine[h]['refs'] for h in hits}
        if len({mine[h]['fmt'] for h in hits}) > 1:  # types with equal code: keep those whose referenced crate vtables load equal texts
            hits = [h for h in hits if refs_equal[h]]
        if not hits:
            continue
        strs_equal = None
        if len({mine[h]['fmt'] for h in hits}) > 1:  # market types (Px<Perp>/Px<Spot>): equal code, the &str they load decides
            node_strs = str_refs(r['read'](r['fn'], len(mine[hits[0]]['body'])), r['fn'], r['read'], img.relative.get)
            hits = [h for h in hits if mine[h]['strs'] == node_strs]
            strs_equal = [t.decode() for t in node_strs]
        if not hits:
            continue
        if len({mine[h]['fmt'] for h in hits}) > 1:
            raise ValueError('%#x pairs with more than one rebuilt type' % r['va'])
        k = hits[0]  # the same type rebuilt in two codegen units gives identical vtables: take the first
        o = mine[k]
        name = o['texts'][0].decode().split()[-1] if o['trait'] == 'Expected' else type_name(o['fmt'])
        callees = compare_callees(r, o)
        slot = SLOTS.get(r['fn'])
        relocs = [dict(offset=24, width=8, kind=R_RELATIVE, addend=r['fn'])]
        extra = {}
        if r['drop'] is not None:
            relocs.insert(0, dict(offset=0, width=8, kind=R_RELATIVE, addend=r['drop']))
            dslot = SLOTS.get(r['drop'])
            extra = dict(drop_target=hex(r['drop']), ours_drop=o['drop_name'], drop_length=len(o['drop']),
                         drop_masked_offsets=sorted(o['drop_mask']), drop_equal_outside_relocation=True,
                         drop_window=dslot[0] if dslot else None, drop_window_component=dslot[1] if dslot else None)
        rows.append(dict(
            address=hex(r['va']), trait=o['trait'], type=name, texts=[t.decode(errors='backslashreplace') for t in o['texts']],
            slot_target=hex(r['fn']), ours_fmt=o['fmt'], ours_vtable=hex(o['vtable_va']),
            node_words=list(struct.unpack('<4Q', node)), ours_words=list(struct.unpack('<4Q', o['vtable'])),
            node_dynamic_relocations={str(k): hex(v) for k, v in dyn.items()},
            vtable_bytes_equal=True, fmt_length=len(o['body']), fmt_masked_offsets=sorted(o['mask']),
            fmt_equal_outside_relocation=True, fmt_callees=callees, source_offset=32 * k,
            slot_window=slot[0] if slot else None, component=slot[1] if slot else None,
            referenced_vtables_texts_equal=refs_equal[k], relocations=relocs,
            **({'referenced_str_texts_equal': strs_equal} if strs_equal is not None else {}),
            **({'slot_dependency': slot[2]} if slot and slot[2] else {}), **extra))
    return rows, blob, [o['fmt'] for o in mine]


def kept(r):
    return r['component'] in REGISTERED and r['address'] not in ELSEWHERE


def shard(rows):
    windows = []
    for i, r in enumerate(rows):
        if not kept(r):
            continue
        windows.append({
            'id': 'node115-ob-%s-vtable-%s' % (r['trait'].lower(), r['address'][2:]), 'target': 'node115', 'component': r['component'],
            'label': LABELS[r['trait']] % (r['type'], r['address']),
            'section': '.data.rel.ro', 'address': int(r['address'], 16), 'size': 32,
            'target_body_sha256': r['node_sha256'],
            'source': {'path': REL + '/vtables.bin', 'encoding': 'binary', 'offset': r['source_offset'], 'length': 32,
                       'body_sha256': r['ours_sha256']},
            'source_kind': 'rustc 1.95.0 compiled vtable (crate in ' + REL + '/crate)',
            'boundary_basis': 'Complete rebuilt single-method vtable: %s, size, align and one %s::fmt slot' % (
                'drop_in_place slot' if 'drop_target' in r else 'null drop', r['trait']),
            'evidence': REL + '/records.json',
            'relocations': {'path': REL + '/records.json', 'pointer': ['vtables', i, 'relocations']}})
        if 'slot_dependency' in r:
            windows[-1]['dependency'] = r['slot_dependency']
    return {'schema_version': 1, 'windows': [], 'data_windows': windows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    rows, blob, names = build()
    img = ownership.Image(ownership.TARGET.read_bytes())
    for r in rows:
        r['node_sha256'] = sha(img.data[img.offset(int(r['address'], 16)):img.offset(int(r['address'], 16)) + 32])
        r['ours_sha256'] = sha(blob[r['source_offset']:r['source_offset'] + 32])
    records = {'target_sha256': ownership.SHA, 'issue': 3915, 'ours_elf_sha256': sha((HERE / 'ours.elf').read_bytes()),
               'ours_slots': names, 'vtables': rows}
    text = json.dumps(records, indent=1) + '\n'
    doc = json.dumps(shard(rows), indent=1) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(text)
        (HERE / 'vtables.bin').write_bytes(blob)
        SHARD.write_text(doc)
    if (HERE / 'records.json').read_text() != text or (HERE / 'vtables.bin').read_bytes() != blob:
        raise ValueError('records.json or vtables.bin differs from the recomputation')
    if SHARD.read_text() != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', ownership.SHA)
    print('ours.elf', records['ours_elf_sha256'], 'rebuilt vtables', len(names))
    for r in rows:
        print(r['address'], r['slot_target'], '%-8s %-18s' % (r['trait'], r['type']), 'words', r['node_words'][:3],
              'dyn', r['node_dynamic_relocations'], 'fmt', r['fmt_length'], 'masked', r['fmt_masked_offsets'], 'texts', r['texts'])
    good = sum(r['vtable_bytes_equal'] and r['fmt_equal_outside_relocation'] and
               r['node_dynamic_relocations'] == dict(([('0', r['drop_target'])] if 'drop_target' in r else []) +
                                                     [('24', r['slot_target'])]) for r in rows)
    print('vtables', len(rows), 'equal with matching slot', good, 'bytes', 32 * len(rows))
    kept_rows = [r for r in rows if kept(r)]
    print('registered', len(kept_rows), 'bytes', 32 * len(kept_rows), 'by component', {c: sum(r['component'] == c for r in kept_rows) for c in REGISTERED},
          'library', sum('slot_dependency' in r for r in kept_rows))
    for r in rows:
        if not kept(r):
            print('not registered', r['address'], r['type'], 'slot window', r['slot_window'], r['component'])
    if good != len(rows):
        raise ValueError('a vtable differs')


if __name__ == '__main__':
    main()
