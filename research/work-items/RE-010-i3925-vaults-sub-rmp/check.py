"""RE-010 #3925. Predict SubAccount MessagePack references outside both writers."""
import argparse
import io
import json
import re
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-sub-rmp'
parent = runpy.run_path('research/work-items/RE-010-i3925-vaults-borrowed-parents/check.py')
v, reg = parent['v'], parent['reg']
extents, frame = parent['extents'], parent['frame']
CASES = {0x274bfc0: ('inline', 686, 0x2755c50), 0x274c270: ('outline', 395, 0x2755900)}
COLLECT = 0x2248b10


def build(out, n):
    release = out/'release'
    funcs = {}
    for obj in sorted((release/'deps').glob('*.rcgu.o')):
        if obj.name.endswith('.rcgu.o.rcgu.o'):
            continue
        for name, body, slots in v.object_relocated_functions(obj.read_bytes()):
            funcs[name] = body, slots
    candidates = {s: pair for s, pair in funcs.items() if 'SubAccount$GT$9serialize' in s}
    assert len(candidates) == 2
    # Borrowed writer has a one-word reference before its config bytes.
    name, = [s for s, (b, _) in candidates.items() if len(b) == n and (n == 686 or b[35] == 11)]
    body, slots = candidates.pop(name)
    other, = candidates.values()
    helpers = {r['symbol']: funcs[r['symbol']] for r in slots if r['kind'] == 4}
    linked = (release/'vaults_lower_rmp').read_bytes()
    tab = ELFFile(io.BytesIO(linked)).get_section_by_name('.symtab')
    sym, = tab.get_symbol_by_name(name)
    start = sym['st_value']
    row = extents(linked)[start]
    assert sym['st_size'] == row['end']-start == len(body) and row['lsda'] is None
    assert v.bp.compare(body, v.va_bytes(linked, start, n), slots)['relocation_qualified']
    return name, body, slots, helpers, row, frame(linked, row, 'cie'), frame(linked, row, 'fde'), other


def predict(data, fs, a):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    for x, (_, n, _) in CASES.items():
        assert v.va_bytes(data, x, n) == bytes(n)

    def edges(x):
        assert x not in CASES
        raw = v.va_bytes(data, x, fs[x]['end']-x)
        ins = list(cs.disasm(raw, x))
        assert sum(i.size for i in ins) == len(raw)
        for i in ins:
            if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
                yield i.address, i.operands[0].imm
            elif 'rip' in i.op_str:
                yield i.address, i.address+i.size+i.disp

    variant, n, sibling = CASES[a]
    assert fs[COLLECT]['end'] == 0x2249947
    calls = [q for q, t in edges(COLLECT) if t == a and v.va_bytes(data, q, 1) == b'\xe8']
    assert len(calls) == (5 if n == 686 else 3)
    refs = list(edges(sibling))

    def functions(length):
        return [t for _, t in refs if t in fs and fs[t]['end']-t == length]

    def literal(e, value):
        ptr, = {t for _, t in e if t < 0x1000000 and v.va_bytes(data, t, len(value)) == value}
        return ptr

    dest = {'Address': literal(refs, b'Address')}
    dest['serialize_newtype_struct'], = set(functions(219))
    if variant == 'inline':
        dest['write_str'], = set(functions(650))
        dest['do_reserve_and_handle'], = set(functions(142))
        keys = []
    else:
        dest['write_str'], = set(functions(1184))
        m, seq, m2, seq2 = functions(713)
        assert m == m2 and seq == seq2 and m != seq
        dest.update(write_map_len=m, write_array_len=seq)
        keys = list(edges(0x274bc70))
        for key in 'nsm':
            dest[key] = literal(keys, key.encode())
    return dict(caller=COLLECT, calls=calls, sibling=sibling, edges=refs, key_edges=keys, destinations=dest)


def role(r):
    assert r['width'] == 4 and r['addend'] == -4
    if r['kind'] == 2:
        return bytes.fromhex(r['rodata_bytes']).decode()
    assert r['kind'] == 4
    key, = [s for s in ('write_map_len', 'write_array_len', 'write_str',
                         'serialize_newtype_struct', 'do_reserve_and_handle') if s in r['symbol']]
    return key


def evaluate(data, fs, a, proof, result):
    name, body, slots, helpers, src, cie, fde, (alt, ars) = result
    size = len(body)
    row = fs[a]
    assert row['end'] == a+size and row['section'] == '.text' and row['lsda'] is None
    assert v.masked_hits(data, body, slots) == [a]
    assert not v.masked_hits(data, alt, ars)
    raw = v.va_bytes(data, a, size)
    alt_diff = None
    if size == 395:
        assert len(alt) == size and v.mask_of(slots) == v.mask_of(ars)
        alt_diff = [i for i in range(size) if alt[i] != raw[i] and i not in v.mask_of(ars)]
        assert alt_diff == [35, 123, 184, 254]
    else:
        assert len(alt) == 761
    dest = proof['destinations']
    assert {role(r) for r in slots} == set(dest)
    code = bytearray(body)
    comparisons = {}
    for r in slots:
        key = role(r)
        d = dest[key]
        i = r['offset']
        assert code[i:i+4] == bytes(4)
        struct.pack_into('<i', code, i, d-a-i-4)
        if r['kind'] == 4 and key not in comparisons:
            assert body[i-1] == 0xe8
            b, rs = helpers[r['symbol']]
            t = v.va_bytes(data, d, fs[d]['end']-d)
            diff = None if len(b) != len(t) else [j for j in range(len(t)) if b[j] != t[j] and j not in v.mask_of(rs)]
            comparisons[key] = dict(address=d, size=len(b), target_size=len(t), object_sha256=v.sha(b),
                                    target_sha256=v.sha(t), slots=[s['offset'] for s in rs], unmasked_diff=diff)
            print(key, hex(d), len(b), len(t), diff)
    code = bytes(code)
    assert code == raw and v.masked_hits(data, code, []) == [a]
    before, actual, literals, controls = v.check(data, a, body, slots)
    assert actual == [dest[role(r)] for r in slots]
    outside = size-4*len(slots)
    assert controls == dict(bit_flip_sites=outside, bit_flips_rejected=outside,
                            reloc_shifts_rejected=len(slots), truncation_rejected=1)
    for r in slots:
        wrong = bytearray(code)
        wrong[r['offset']] ^= 1
        assert wrong != raw
    assert not v.bp.compare(body, v.va_bytes(data, a+1, size), slots)['relocation_qualified']
    assert cie == frame(data, row, 'cie')
    moved = bytearray(fde)
    struct.pack_into('<Ii', moved, 4, row['fde']+4-row['cie'], a-row['fde']-8)
    assert moved == frame(data, row, 'fde')
    print([hex(q) for q in proof['calls']], '->', hex(a), hex(a+size), 'literal slots', literals)
    print(v.sha(body), before['raw_equal_bytes'], outside, len(slots), v.sha(code), size, len(cie), len(fde))
    print('other writer', len(alt), alt_diff, 'shift and wrong placements rejected', controls)
    return dict(start=a, end=a+size, source_frame=src, target_frame=row, cie=cie.hex(),
                source_fde=fde.hex(), placed_fde=moved.hex(), symbol=name, slots=slots,
                object_sha256=v.sha(body), target_body_sha256=v.sha(code), before=before,
                after=v.bp.compare(code, raw, []), proof=proof, helpers=comparisons, controls=controls,
                alternative=dict(length=len(alt), sha256=v.sha(alt), diff=alt_diff)), code


def stable(doc):
    for row in doc['records']:
        for obj in [row, *row['slots']]:
            obj['symbol'] = re.sub(r'[a-f0-9]{16,32}|(?<=\.llvm\.)\d+', '<hash>', obj['symbol'])
        del row['source_frame'], row['source_fde']
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('out', type=Path)
    ap.add_argument('--register', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fs = extents(data)
    print(v.TARGET_SHA256)
    text = v.TextView(data)
    base = data.index(text.blob)-text.va
    blank = bytearray(data)
    for a, (_, n, _) in CASES.items():
        blank[base+a:base+a+n] = bytes(n)
    proofs = {a: predict(bytes(blank), fs, a) for a in CASES}
    records, windows, placed, objects = [], [], b'', b''
    existing = reg.load()['windows']
    for a, (variant, n, _) in CASES.items():
        paths = [(args.out/f'{variant}{i}').resolve() for i in (1, 2)]
        assert paths[0] != paths[1]
        result = build(paths[0], n)
        assert result == build(paths[1], n)
        item, code = evaluate(data, fs, a, proofs[a], result)
        records.append(item)
        source = dict(path=PACKET+'/placed.bin', encoding='binary', offset=len(placed), length=n, body_sha256=v.sha(code))
        prior, = [w for w in existing if w['target'] == 'node115' and w['start'] < a+n and w['end'] > a]
        if prior.get('placement_evidence') == PACKET+'/records.json':
            prior = prior['prior_candidate']
        assert prior['component'] == 'vaults' and prior['id'] == f'node115-l1-subaccount-writers-{a:x}'
        assert prior['start'] == a and prior['end'] == a+n and prior['target_body_sha256'] == v.sha(code)
        src = prior['source']
        assert src['body_sha256'] == item['object_sha256']
        assert Path(src['path']).read_bytes()[src['offset']:src['offset']+n] == result[1]
        update = dict(prior, source=source, prior_candidate=prior, placement_evidence=PACKET+'/records.json',
                      boundary_basis='Full .text FDE, rebuilt STT_FUNC, calls from 0x2248b10, unique placed hit and CIE/FDE replay')
        del update['relocations']
        windows.append(update)
        placed += code
        objects += result[1]
    files = {'records.json': (json.dumps(dict(target_sha256=v.TARGET_SHA256, records=records), indent=1, sort_keys=True)+'\n').encode(),
             'placed.bin': placed, 'object.bin': objects}
    for path, b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path == 'records.json':
            assert stable(json.loads(saved)) == stable(json.loads(b))
        else:
            assert saved == b
    if args.register:
        reg.replace_windows(windows, evidence={PACKET+'/'+k: v.sha(b) for k, b in files.items()})


if __name__ == '__main__':
    main()
