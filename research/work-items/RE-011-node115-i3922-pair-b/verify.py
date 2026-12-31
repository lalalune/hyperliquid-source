"""RE-011 #3922. Offline post-ThinLTO error data and unwind comparison."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FORWARD, API = 0x174c7b0, 0x174c930
check = uc.require
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads((ROOT / path).read_bytes())


def fields(w):
    ref = w['relocations']
    rows = read(ref['path'])
    check(rows['target_sha256'] == SHA, 'candidate digest')
    for key in ref['pointer']:
        rows = rows[key]
    return [(r['offset'], r['width'], r.get('kind', r.get('type')), r['addend']) for r in rows]


def candidate(w, code):
    s = w['source']
    start = s['offset']
    body = (ROOT / s['path']).read_bytes()[start:start + s['length']]
    check(sha(body) == s['body_sha256'] and len(body) == len(code), 'registry source')
    rels = fields(w)
    check(uc.same_code(body, [(i, size) for i, size, _, _ in rels], code), 'registry comparison')
    return body, rels


def raw(elf, name, va, size):
    s = elf.secs[name]
    pos = elf._offset(name, va)
    check(pos + size <= s['offset'] + s['size'] and s['flags'] & 6 == 2, 'data bounds')
    return elf.data[pos:pos + size]


def unwind(obj, sec, elf, start, insns, mutants):
    source, target = obj.frame(sec, 0), elf.frame(start)
    i, at, end, (cie, _), _ = obj._sites[sec, 0]
    rel = obj.relocations(i)
    table, off = obj.place(rel[at + 17])
    check(obj.place(rel[at + 8]) == (sec, 0) and off == 0 and not obj.relocations(table), 'FDE links')
    check(obj.section_name(table) == f'.gcc_except_table.rpc_{start:x}', 'LSDA link')
    lsda, addr = obj.section(table), target['lsda_va']
    linked = raw(elf, '.gcc_except_table', addr, len(lsda))
    check(lsda == linked and lsda == source['lsda'].ljust(28, b'\0'), 'LSDA bytes')
    check(source['range'] == obj.sh[sec][5] and source['sites'] == target['sites'], 'ranges')
    verdict = uc.cause(source, target)
    check(verdict == ('equal' if start == FORWARD else 'padding'), 'frame program')
    check(uc.trimmed(source['cfa']) == target['cfa'], 'extra CFI')
    slot = elf.cies[target['cie_va']]['personality_slot']
    check(source['personality'] == 'rust_eh_personality' and slot == 0x64efa28, 'personality')
    sites = []
    for lo, size, pad, action in source['sites']:
        hi = start + lo + size
        check(start + lo in insns and (hi in insns or hi == start + source['range']), 'site bounds')
        check(action == 0 and (not pad or start + pad in insns), 'landing pad')
        calls = [hex(a) for a, name in insns.items() if start + lo <= a < hi and name == 'call']
        sites.append([hex(start + lo), hex(hi), hex(start + pad) if pad else None, calls])
    if start == API:
        mutants['landing pad'] = (obj.sh[table][4] + 8, 'LSDA bytes')
        mutants['CFA instruction'] = (obj.sh[i][4] + at + 23, 'frame program')
    return dict(fde=hex(target['fde']), cie=hex(target['cie_va']), personality_slot=hex(slot),
                compiled_cie=cie.hex(), linked_cie=elf._record_bytes(target['cie_va']).hex(),
                compiled_fde=obj.section(i)[at:end].hex(), linked_fde=elf._record_bytes(target['fde']).hex(),
                verdict=verdict, lsda=hex(addr), compiled=lsda.hex(), linked=linked.hex(),
                logical_size=len(source['lsda']), sites=sites)


def compare(blob, elf, registry, ro, base, mutants):
    obj = uc.Object(blob)
    rows, data = [], {}
    for start in (FORWARD, API):
        w, = [r for r in registry if r['target'] == 'node115' and r['start'] == start]
        _, sec, pos, n = next(f for f in obj.functions() if f'rpc_{start:x}' in f[0])
        src, code = obj.section(sec), elf.body(start, n)
        check(w['component'] == 'evm-rpc' and pos == 0 and len(src) == n == w['end'] - start
              and sha(code) == w['target_body_sha256'], 'consumer extent')
        placed, remain = candidate(w, code)
        prior, original = candidate(w['prior_candidate'], code)
        rels = obj.relocations(sec)
        check(src == prior and [(k, 4, t, a) for k, (t, _, a) in rels.items()] == original, 'consumer')
        instructions = list(decoder.disasm_lite(code, start))
        insns = {a: name for a, _, name, _ in instructions}
        check(sum(r[1] for r in instructions) == n, 'disassembly')
        frame = unwind(obj, sec, elf, start, insns, mutants)
        xrefs, predicted, unplaced = [], bytearray(placed), remain.copy()
        for k, (kind, sym, add) in rels.items():
            _, typ, sh, val, size = obj.syms[sym]
            section = obj.section_name(sh)
            if not section.startswith('.rodata'):
                continue
            check((k, 4, kind, add) in remain and (kind, add) == (2, -4), 'PC32 residual')
            field = start + k
            check(insns[field - 3] == 'lea' and code[k-3:k-2] in (b'\x48', b'\x4c')
                  and code[k-2] == 0x8d and code[k-1] & 0xc7 == 5, 'RIP LEA')
            if typ == 3 and val == size == 0:
                size = obj.sh[sh][5]
            else:
                check(typ == 1 and size > 0 and section == '.rodata.str1.1', 'merged symbol')
            original_data = obj.section(sh)[val:val+size]
            check(len(original_data) == size, 'section bounds')
            cells = obj.relocations(sh)
            expected, entries = original_data, []
            if cells:
                check(section == '.rodata.rpc_174c930' and original_data == bytes(16)
                      and list(cells) == [0, 4, 8, 12], 'dispatch extent')
                for j, rel in cells.items():
                    dest, offset = obj.place(rel)
                    pc = start + offset - j
                    check(dest == sec and pc in insns, 'branch boundary')
                    entries.append([j, offset, hex(pc)])
                # Recover the base without using the LEA. Compare every aligned first cell.
                hits = [base + 4*i for i, (d,) in enumerate(struct.iter_unpack('<i', ro))
                        if base + 4*i + d == start + entries[0][1] and 4*i+size <= len(ro)
                        and all(struct.unpack_from('<i', ro, 4*i+j)[0] + base + 4*i == start + a - j
                                for j, a, _ in entries)]
                # Redirect slot zero to slot one's valid landing instruction.
                mutants['dispatch addend'] = (obj.rela[sh][4] + 16, 'rodata bytes', 0x32 ^ 0x71)
                if len(hits) == 1:
                    expected = b''.join(struct.pack('<i', start + a - hits[0] - j) for j, a, _ in entries)
            else:
                hits = []
                at = ro.find(expected)
                while at >= 0:
                    hits.append(base + at)
                    at = ro.find(expected, at + 1)
                if section.startswith('.rodata..Lswitch'):
                    mutants['code table'] = (obj.sh[sh][4] + 4, 'rodata bytes')
                if size == 28:
                    mutants['format terminator'] = (obj.sh[sh][4] + val + size - 1, 'rodata bytes')
            if len(hits) == 1:
                struct.pack_into('<i', predicted, k, hits[0] + add - field)
                unplaced.remove((k, 4, kind, add))
            # Now verify the address used by the captured instruction, including duplicate literals.
            va = field + 4 + struct.unpack_from('<i', code, k)[0]
            linked = raw(elf, '.rodata', va, size)
            check(expected == linked and va in hits, 'rodata bytes')
            record = dict(section=section, symbol_offset=val, size=size, compiled=original_data.hex(),
                          linked=linked.hex(), cells=entries, matches=len(hits))
            check(data.setdefault(hex(va), record) == record, 'shared data')
            xrefs.append([hex(field-3), code[k-3:k+4].hex(), k, hex(va), len(hits) == 1])
        check(uc.same_code(predicted, [(k, size) for k, size, _, _ in unplaced], code), 'placement')
        if start == FORWARD:
            # Change only the symbol index, preserving all instruction bytes and relocation kinds.
            mutants['crossed message'] = (obj.rela[sec][4] + 24 + 12, 'rodata bytes',
                                           rels[101][1] ^ rels[108][1])
        rows.append(dict(window=w['id'], start=hex(start), end=hex(start+n), source_sha256=sha(src),
                         target_sha256=sha(code), relocations=len(rels), residual=len(remain),
                         raw_equal_before=sum(x == y for x, y in zip(placed, code)),
                         raw_equal_after=sum(x == y for x, y in zip(predicted, code)),
                         remaining_offsets=[r[0] for r in unplaced], xrefs=xrefs, unwind=frame))
        if start == API:
            mutants['consumer opcode'] = (obj.sh[sec][4], 'consumer')
    return dict(packet=HERE.name, target_sha256=SHA, object_sha256=sha(blob), functions=rows, rodata=data)


def overlaps(data):
    idx = read('research/data-windows.json')
    check(idx['targets']['node115']['sha256'] == SHA, 'data target')
    spans = [(int(k, 16), int(k, 16) + r['size']) for k, r in data.items()]
    hits = []
    for path in [None] + idx['shards']:
        for r in (read(path) if path else idx).get('data_windows', []):
            if r['target'] == 'node115' and any(a < r['address'] + r['size'] and r['address'] < b
                                                for a, b in spans):
                hits.append(r['id'])
    return hits


def main():
    blob = Path(sys.argv[1]).read_bytes()
    check((ROOT / 'artifacts/node/115/hl-node').stat().st_size == 105896032, 'target size')
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        check(sha(image) == SHA, 'node115')
        elf = uc.Image(image, uc.TARGET_NAMES)
        ro = elf.secs['.rodata']
        inputs = (elf, read('research/byte-windows/fp-evm-rpc.json')['windows'],
                  image[ro['offset']:ro['offset']+ro['size']], ro['address'])
        mutants = {}
        result = compare(blob, *inputs, mutants)
        rel = elf.secs['.rela.dyn']
        dyn = image[rel['offset']:rel['offset'] + rel['size']]
        slots = [(kind, target) for at, kind, target in struct.iter_unpack('<QQq', dyn) if at == 0x64efa28]
        check(slots == [(8, 0x5cad7b0)], 'personality slot relocation')
        result['personality'] = ['0x64efa28', 'R_X86_64_RELATIVE', '0x5cad7b0', elf.slots[0x64efa28]]
        result['overlaps'] = overlaps(result['rodata'])
        check(result['overlaps'] == ['node115-serialization-diagnostics-43b857'], 'registry overlap')
        check(len(mutants) == 7, 'control count')
        objects = result['rodata']
        check(len(objects) == 10 and len([r for r in objects.values() if r['matches'] == 1]) == 7, 'objects')
        check([len(r['remaining_offsets']) for r in result['functions']] == [3, 12], 'residuals')
        result['totals'] = dict(rodata_bytes=sum(r['size'] for r in objects.values()),
                                unique_layout_bytes=sum(r['size'] for r in objects.values() if r['matches'] == 1),
                                pc32_fields=sum(len(r['xrefs']) for r in result['functions']),
                                lsda_section_bytes=sum(len(bytes.fromhex(r['unwind']['compiled']))
                                                       for r in result['functions']))
        check(result['totals'] == dict(rodata_bytes=213, unique_layout_bytes=144,
                                      pc32_fields=11, lsda_section_bytes=56), 'scope')
        rejected = {}
        for name, (at, reason, *mask) in mutants.items():
            bad = bytearray(blob)
            bad[at] ^= mask[0] if mask else 1
            try:
                compare(bytes(bad), *inputs, {})
            except ValueError as exc:
                check(str(exc) == reason, f'{name} unexpected failure: {exc}')
                rejected[name] = [hex(at), blob[at], bad[at], str(exc)]
            else:
                raise ValueError(f'{name} mutation accepted')
        result['rejected'] = rejected
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
