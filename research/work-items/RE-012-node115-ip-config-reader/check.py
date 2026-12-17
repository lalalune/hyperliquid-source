"""Compare the rebuilt IP config reader with node #115 0x47735e0.

Usage: python3 -B check.py TARGET_DIR [--write]
TARGET_DIR is the CARGO_TARGET_DIR of a release build of this workspace linked
with RUSTFLAGS='-C link-arg=-Wl,--emit-relocs', so the relocation fields come
from the link of the committed source, not from node bytes. Without --write,
rebuilt.hex and records.json must equal the regenerated data.
"""
import hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
import foundation_lsda_call_site as lsda

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# (start, end, symbol prefix): read_from_file::<AlertConfig>, FDE extent without padding.
TARGETS = [(0x47735e0, 0x477390a, '_ZN5model14read_from_file17')]
PC, PLT = 2, 4
GOT = (9, 41, 42)


def sections(data):
    shoff, = struct.unpack_from('<Q', data, 0x28)
    ent, num, strndx = struct.unpack_from('<HHH', data, 0x3a)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * ent) for i in range(num)]
    names = rows[strndx]
    def name(o):
        b = data[names[4] + o:]
        return b[:b.index(0)].decode()
    return {name(r[0]): dict(type=r[1], addr=r[3], offset=r[4], size=r[5], link=r[6], entsize=r[9]) for r in rows}


def read_va(data, secs, va, size):
    for s in secs.values():
        if s['type'] in (1, 14, 15) and s['addr'] and s['addr'] <= va and va + size <= s['addr'] + s['size']:
            return data[s['offset'] + va - s['addr']: s['offset'] + va - s['addr'] + size]
    raise ValueError(hex(va))


def symtab(data, secs):
    st, strs = secs['.symtab'], secs['.strtab']
    out = []
    for i in range(st['size'] // 24):
        n, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, st['offset'] + 24 * i)
        b = data[strs['offset'] + n:]
        out.append((b[:b.index(0)].decode(errors='replace'), info & 15, shndx, value, size))
    return out


def got_slots(data, secs):
    slots, dyn = {}, symtab_dyn(data, secs)
    for name in ('.rela.dyn', '.rela.plt'):
        if name not in secs:
            continue
        s = secs[name]
        for i in range(0, s['size'], 24):
            off, info, add = struct.unpack_from('<QQq', data, s['offset'] + i)
            kind, index = info & 0xffffffff, info >> 32
            slots[off] = add if kind == 8 else dyn[index] if kind in (6, 7) else None
    return slots


def symtab_dyn(data, secs):
    st, strs = secs['.dynsym'], secs['.dynstr']
    out = []
    for i in range(st['size'] // 24):
        n, = struct.unpack_from('<I', data, st['offset'] + 24 * i)
        b = data[strs['offset'] + n:]
        out.append(b[:b.index(0)].decode())
    return out


def referent(data, secs, slots, va, offset, kind):
    disp, = struct.unpack_from('<i', read_va(data, secs, va + offset, 4))
    place = va + offset + 4 + disp
    return slots.get(place, place) if kind in GOT else place


def call_sites(data, secs, start):
    eh, gcc = secs['.eh_frame'], secs['.gcc_except_table']
    _, fdes = lsda.walk_eh_frame(data[eh['offset']:eh['offset'] + eh['size']], eh['addr'])
    fde, = [f for f in fdes if f['entry'] == start]
    table = lsda.decode_lsda(data[gcc['offset']:gcc['offset'] + gcc['size']], fde['lsda']['value'], gcc['addr'])
    return [[s['start_offset'], s['byte_length'], int(s['landing_pad'], 16) if s['landing_pad'] else 0, s['action']]
            for s in table['call_sites']]


def compare_one(node, nsecs, nslots, data, secs, syms, rslots, start, end, prefix, source_offset):
    native = read_va(node, nsecs, start, end - start)
    (name, _, _, va, size), = [s for s in syms if s[1] == 2 and s[0].startswith(prefix)]
    code = read_va(data, secs, va, size)
    rela = secs['.rela.text']
    relocations, rebuilt_names = [], []
    for i in range(0, rela['size'], 24):
        off, info, add = struct.unpack_from('<QQq', data, rela['offset'] + i)
        if va <= off < va + size:
            kind, index = info & 0xffffffff, info >> 32
            sym = syms[index]
            relocations.append(dict(offset=off - va, kind=kind, addend=add))
            rebuilt_names.append(sym[0] if sym[1] != 3 else f'section {sym[2]}')
    comparison = bp.compare(code, native, relocations)
    bindings = []
    for r, rname in zip(relocations, rebuilt_names):
        n = referent(node, nsecs, nslots, start, r['offset'], r['kind'])
        b = referent(data, secs, rslots, va, r['offset'], r['kind'])
        if rname.startswith('section') and isinstance(b, int):
            rname = next((s[0] for s in syms if s[1] == 2 and s[3] == b), rname)
        bindings.append(dict(**r, rebuilt_symbol=rname, rebuilt_referent=b if isinstance(b, str) else hex(b),
                             native_referent=n if isinstance(n, str) else hex(n)))
    pairs = {(x['rebuilt_referent'], x['native_referent']) for x in bindings}
    bijective = len(pairs) == len({p[0] for p in pairs}) == len({p[1] for p in pairs})
    native_sites, rebuilt_sites = call_sites(node, nsecs, start), call_sites(data, secs, va)
    record = dict(start=start, end=end, symbol=name, source_offset=source_offset, source_size=size,
                  source_body_sha256=hashlib.sha256(code).hexdigest(),
                  target_body_sha256=hashlib.sha256(native).hexdigest(),
                  relocations=relocations, bindings=bindings, referent_bijection=bijective,
                  native_call_sites=native_sites, rebuilt_call_sites=rebuilt_sites,
                  call_sites_equal=native_sites == rebuilt_sites, comparison=comparison)
    return code, record


def rodata(blob, s, va):
    sec = s.get('.rodata')
    return sec and sec['addr'] <= va < sec['addr'] + sec['size']


def common_prefix(a, b):
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return n


def main():
    binary = Path(sys.argv[1]) / 'release/ip-config-reader'
    node = NODE.read_bytes()
    assert hashlib.sha256(node).hexdigest() == SHA256
    nsecs = sections(node)
    data = binary.read_bytes()
    secs = sections(data)
    syms = symtab(data, secs)
    rslots, nslots = got_slots(data, secs), got_slots(node, nsecs)
    blob, records = b'', []
    for start, end, prefix in TARGETS:
        code, record = compare_one(node, nsecs, nslots, data, secs, syms, rslots, start, end, prefix, len(blob))
        blob += code
        records.append(record)
    reader, = records
    literals = []
    for x in reader['bindings']:
        if x['kind'] != PC:
            continue
        b, n = int(x['rebuilt_referent'], 16), int(x['native_referent'], 16)
        if rodata(data, secs, b) and rodata(node, nsecs, n):
            rb, nb = read_va(data, secs, b, 64), read_va(node, nsecs, n, 64)
            shared = common_prefix(rb, nb)
            literals.append(dict(offset=x['offset'], rebuilt=rb[:max(shared, 16)].hex(), shared_prefix=shared))
    reader['rodata_literals'] = literals
    doc = dict(target_sha256=SHA256, records=records)
    text = json.dumps(doc, indent=1) + chr(10)
    hexed = blob.hex() + chr(10)
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(text)
        (HERE / 'rebuilt.hex').write_text(hexed)
    else:
        assert (HERE / 'records.json').read_text() == text, 'records.json differs'
        assert (HERE / 'rebuilt.hex').read_text() == hexed, 'rebuilt.hex differs'
    for r in records:
        c = r['comparison']
        print(json.dumps(dict(start=hex(r['start']), bytes=c['bytes'], raw_equal_bytes=c['raw_equal_bytes'],
                              relocation_bytes=c['relocation_bytes'],
                              relocation_qualified=c['relocation_qualified'], relocations=len(r['relocations']),
                              referent_bijection=r['referent_bijection'], call_sites_equal=r['call_sites_equal'],
                              rodata_shared_prefixes=[x['shared_prefix'] for x in r['rodata_literals']])))


if __name__ == '__main__':
    main()
