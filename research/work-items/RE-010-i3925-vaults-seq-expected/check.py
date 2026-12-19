"""RE-010 #3925. Resolve VaultRelationship sequence visitors and Expected tables."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = str(HERE.relative_to(Path.cwd()))
SEED = HERE.parent / 'RE-010-i3925-vaults-seed-json'
lib = runpy.run_path(str(SEED / 'check.py'))
v, reg, objects, extents, refs, relative, read, masked, hits, place, one = (
    lib[k] for k in 'v reg objects extents refs relative read masked hits place one'.split())
unwind = lib['mod']['unwind']
EXPECTED = lib['mod']['EXPECTED']
SEQ = (0x2863eb0, 0x4445600)
FMT = (0x292dd30, 0x44dc290, 0x4d9c2d0)
JSON = (0x1ed3f10, 0x40737f0)
RMP = (0x2863fa0, 0x44453d0, 0x4d63120)
SIZE = dict.fromkeys(SEQ, 226) | dict.fromkeys(FMT, 25)
ROLES = ('next', 'tag', 'next', 'seed', 'table', 'error', 'table')


def table(mem, rel, ptr):
    assert read(mem, ptr, 32) == struct.pack('<4Q', 0, 0, 1, 0)
    assert all(ptr+i not in rel for i in (0, 8, 16))
    return rel[ptr+24]


def slots(relocs, roles):
    names = {}
    result = []
    for r, role in zip(relocs, roles, strict=True):
        assert names.setdefault(role, r['symbol']) == r['symbol']
        assert r['type'] == (2 if role in ('table', 'text') else 4) and r['addend'] == -4
        result.append(dict(role=role, **{k:r[k] for k in ('offset', 'type', 'addend')}))
    assert len(set(names.values())) == len(names)
    return result


def build(out):
    mem = (out/'release/alt_trading_json_w2_bin').read_bytes()
    fs, rel = extents(mem), refs(mem)
    syms = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    candidates = {s.name:s['st_value'] for s in syms.iter_symbols()
                  if s['st_size'] == 226 and 'VaultRelationship' in s.name and 'visit_seq' in s.name}
    rows = list(objects(out, [k.encode() for k in candidates]))
    assert len(rows) == len(candidates) == 3 and len({b for _, b, _ in rows}) == 1
    deps = {r['symbol'].encode() for _, _, rs in rows for r in rs if r['type'] == 4}
    helpers = {k:(b, rs) for k, b, rs in objects(out, deps)}
    prior = (SEED/'object.bin').read_bytes()
    profiles, selected, formats = [], [], set()
    for name, body, rs in sorted(rows, key=lambda row:candidates[row[0]]):
        a = candidates[name]
        fields = slots(rs, ROLES)
        assert fs[a]['end'] == a+226 and masked(body, fields, read(mem, a, 226))
        calls = {}
        for r, role in zip(rs, ROLES):
            x = relative(mem, a+r['offset'])
            if role == 'table':
                formats.add(table(mem, rel, x))
                continue
            b, rr = helpers[r['symbol']]
            assert fs[x]['end'] == x+len(b) and masked(b, rr, read(mem, x, len(b)))
            assert any(s['st_value'] == x for s in syms.get_symbol_by_name(r['symbol']))
            assert calls.setdefault(role, (b, rr)) == (b, rr)
        profiles.append(dict(start=a, sizes={k:len(b) for k,(b,_) in calls.items()},
                             seed_sha256=v.sha(calls['seed'][0])))
        if calls['seed'][0] == prior:
            selected.append((body, fields, fs[a], calls))
    (body, fields, src, calls), = selected
    assert sorted(p['sizes']['seed'] for p in profiles) == [2736, 3391, 3391]
    fn = one(formats)
    fmt, = [s.name for s in syms.iter_symbols() if s['st_value'] == fn and s['st_size'] == 25]
    assert 'Expected' in fmt
    (_, b, rr), = objects(out, [fmt.encode()])
    ff = slots(rr, ['text'])
    assert ff[0]['offset'] == 14 and fs[fn]['end'] == fn+25
    assert masked(b, ff, read(mem, fn, 25))
    assert read(mem, relative(mem, fn+14), len(EXPECTED)) == EXPECTED
    return mem, {226:(body, fields, src), 25:(b, ff, fs[fn])}, calls, profiles


def predict(mem, fs):
    assert all(read(mem, a, n) == bytes(n) for a,n in SIZE.items())
    rel = refs(mem)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True

    def size(x):
        return fs[x]['end']-x if x in fs else 0

    def edges(a):
        assert a not in SIZE
        for i in cs.disasm(read(mem, a, size(a)), a):
            if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
                yield i.address, i.operands[0].imm
            elif 'rip' in i.op_str:
                yield i.address, i.address+i.size+i.disp

    def child(a, n):
        return one(x for _, x in edges(a) if size(x) == n)

    def shared(n, edge):
        return one(a for a in fs if size(a) == n and any(x == edge for _,x in edges(a)))

    ro = ELFFile(io.BytesIO(mem)).get_section_by_name('.rodata')
    assert ro.data().count(EXPECTED) == 1
    text = ro['sh_addr']+ro.data().index(EXPECTED)
    result = {}
    for i, peer in enumerate(RMP):
        assert size(peer) == 556
        sites = [(p,x) for p,x in edges(peer) if x+24 in rel and size(rel[x+24]) == 25]
        ptr = one(x for p,x in sites)
        fn = table(mem, rel, ptr)
        assert fn == FMT[i]
        result[fn] = dict(dest=dict(text=text), rmp=peer, table_refs=[p for p,x in sites], table=ptr, method=fn)
        if i == 2:
            continue
        caller = JSON[i]
        seq = child(caller, 226)
        assert seq == SEQ[i]
        parent = child(caller, 2816)
        access = child(parent, 535)
        peek = child(parent, 102)
        assert peek == child(caller, 102) == child(access, 102)
        error = child(parent, 134)
        alt = one(x for _,x in edges(caller) if rel.get(x+24) == fn)
        assert alt != ptr and table(mem, rel, alt) == fn
        dest = dict(next=shared(303, peek), tag=child(access, 378), seed=child(parent, 3391),
                    table=ptr, error=shared(82, error))
        result[seq] = dict(dest=dest, caller=caller, call=one(p for p,x in edges(caller) if x == seq),
                           map=parent, access=access, peek=peek, error=error, alternate_table=alt)
    return result


def check(args):
    assert len({d.resolve() for d in args.dirs}) == 2
    mem, models, helpers, profiles = build(args.dirs[0])
    assert (mem, models, helpers, profiles) == build(args.dirs[1])
    data = v.load_target()
    fs = extents(data)
    text = ELFFile(io.BytesIO(data)).get_section_by_name('.text')
    blank = bytearray(data)
    for a, n in SIZE.items():
        assert fs[a]['end'] == a+n and fs[a]['section'] == '.text'
        off = a-text['sh_addr']+text['sh_offset']
        blank[off:off+n] = bytes(n)
    proof = predict(bytes(blank), fs)
    print(v.TARGET_SHA256, 'two builds agree', v.sha(mem))
    print('identical visit_seq objects, linked profiles', profiles)
    existing = reg.load()['windows']
    packed, records, windows = b'', [], []
    for a,n in SIZE.items():
        b, rs, src = models[n]
        dest = proof[a]['dest']
        code = place(b, rs, a, dest)
        raw = read(data, a, n)
        assert code == raw and hits(data, fs, code, []) == [a]
        assert masked(b, rs, raw)
        assert not masked(b, rs, raw[:-1]) and not masked(b, rs, read(data, a+1, n))
        for j in range(n):
            bad = bytearray(raw)
            bad[j] ^= 1
            assert masked(b, rs, bad) == (j in v.mask_of(rs))
        for k,x in dest.items():
            assert place(b, rs, a, dest | {k:x+1}) != raw
        matched = {}
        if n == 226:
            assert place(b, rs, a, dest | dict(table=proof[a]['alternate_table'])) != raw
            for k,(hb,hr) in helpers.items():
                x = dest[k]
                assert fs[x]['end'] == x+len(hb) and masked(hb, hr, read(data,x,len(hb)))
                matched[k] = dict(size=len(hb), slots=len(hr), object_sha256=v.sha(hb))
        saved = unwind(mem, src, data, fs[a])
        before = sum(x == y for x,y in zip(b,raw))
        print(hex(a), before, '->', n, {k:hex(x) for k,x in dest.items()}, 'helpers', len(matched))
        records.append(dict(start=a, end=a+n, proof=proof[a], helpers=matched,
                            placed_sha256=v.sha(code), raw_before=before, raw_after=n,
                            source_frame=src, target_frame=fs[a], unwind=saved, fields=rs))
        old, = [w for w in existing if w['target']=='node115' and w['start']<a+n and w['end']>a]
        if old.get('placement_evidence') == PACKET+'/records.json':
            old = old['prior_candidate']
        assert old['component'] == 'vaults' and old['start'] == a and old['end'] == a+n
        assert old['target_body_sha256'] == v.sha(code) and old['relocations']
        prev = old['source']
        blob = Path(prev['path']).read_bytes()
        if prev['encoding'] == 'hex':
            blob = bytes.fromhex(blob.decode())
        i = prev['offset']
        assert blob[i:i+n] == b and v.sha(b) == prev['body_sha256']
        source = dict(path=PACKET+'/placed.bin', encoding='binary', offset=len(packed),
                      length=n, body_sha256=v.sha(code))
        label = 'JSON visit_seq' if n == 226 else 'Expected::fmt'
        row = dict(old, prior_candidate=old, source=source, placement_evidence=PACKET+'/records.json',
                   label=f'VaultRelationship {label} ({hex(a)})',
                   boundary_basis='Complete .text FDE, two Rust STT_FUNC builds, caller and vtable links, CIE/FDE replay')
        del row['relocations']
        windows.append(row)
        packed += code
    print('shift, truncation, bit corruption, displaced bindings and alternate tables rejected')
    doc = dict(target_sha256=v.TARGET_SHA256, profiles=profiles, records=records)
    files = {'records.json':(json.dumps(doc, sort_keys=True, indent=1)+'\n').encode(),
             'placed.bin':packed, 'object.bin':models[226][0]+models[25][0]}
    for name,b in files.items():
        if args.write:
            (HERE/name).write_bytes(b)
        assert (HERE/name).read_bytes() == b
    if args.register:
        reg.replace_windows(windows, evidence={PACKET+'/'+name:v.sha(b) for name,b in files.items()})


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('run with Python assertions enabled')
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    check(parser.parse_args())
