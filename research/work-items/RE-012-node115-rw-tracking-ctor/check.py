"""Compare the rebuilt rw_lock tracking constructor with node #115 0x4771dc0.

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
START, END = 0x4771dc0, 0x4771f65
SYMBOL = '_ZN5model8Tracking3new'
# Formatting template: literal length byte, the 32 literal bytes, then one argument.
TEMPLATE = b' blocked_writer/profiled_rw_lock/\xc0\x00'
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


def main():
    binary = Path(sys.argv[1]) / 'release/rw-tracking'
    node = NODE.read_bytes()
    assert hashlib.sha256(node).hexdigest() == SHA256
    nsecs = sections(node)
    native = read_va(node, nsecs, START, END - START)
    data = binary.read_bytes()
    secs = sections(data)
    syms = symtab(data, secs)
    (name, _, _, va, size), = [s for s in syms if s[1] == 2 and s[0].startswith(SYMBOL)]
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
    rslots, nslots = got_slots(data, secs), got_slots(node, nsecs)
    bindings = []
    for r, rname in zip(relocations, rebuilt_names):
        n = referent(node, nsecs, nslots, START, r['offset'], r['kind'])
        b = referent(data, secs, rslots, va, r['offset'], r['kind'])
        bindings.append(dict(**r, rebuilt_symbol=rname, rebuilt_referent=b if isinstance(b, str) else hex(b),
                             native_referent=n if isinstance(n, str) else hex(n)))
    pairs = {(x['rebuilt_referent'], x['native_referent']) for x in bindings}
    bijective = len(pairs) == len({p[0] for p in pairs}) == len({p[1] for p in pairs})
    template_sites = [x for x in bindings if x['kind'] == PC
                      and read_va(data, secs, int(x['rebuilt_referent'], 16), len(TEMPLATE)) == TEMPLATE]
    templates_equal = len(template_sites) == 1 and read_va(
        node, nsecs, int(template_sites[0]['native_referent'], 16), len(TEMPLATE)) == TEMPLATE
    def empty_table(blob, s, slots, at):
        ctrl = slots.get(at)
        return (isinstance(ctrl, int) and read_va(blob, s, ctrl, 16) == b'\xff' * 16
                and read_va(blob, s, at + 8, 24) == bytes(24))
    tables = {(int(x['rebuilt_referent'], 16), int(x['native_referent'], 16)) for x in bindings
              if x['kind'] == PC and x['offset'] in (156, 171, 362, 404)}
    bases = sorted(tables)
    empty_tables_equal = (len(bases) == 2 and bases[1][0] - bases[0][0] == bases[1][1] - bases[0][1] == 16
                          and empty_table(data, secs, rslots, bases[0][0])
                          and empty_table(node, nsecs, nslots, bases[0][1]))
    native_sites, rebuilt_sites = call_sites(node, nsecs, START), call_sites(data, secs, va)
    record = dict(start=START, end=END, symbol=name, source_offset=0, source_size=size,
                  source_body_sha256=hashlib.sha256(code).hexdigest(),
                  target_body_sha256=hashlib.sha256(native).hexdigest(),
                  relocations=relocations, bindings=bindings,
                  referent_bijection=bijective, format_template_equal=templates_equal,
                  empty_table_constant_equal=empty_tables_equal,
                  native_call_sites=native_sites, rebuilt_call_sites=rebuilt_sites,
                  call_sites_equal=native_sites == rebuilt_sites,
                  comparison=comparison)
    doc = dict(target_sha256=SHA256, records=[record])
    text = json.dumps(doc, indent=1) + '\n'
    hexed = code.hex() + '\n'
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(text)
        (HERE / 'rebuilt.hex').write_text(hexed)
    else:
        assert (HERE / 'records.json').read_text() == text, 'records.json differs'
        assert (HERE / 'rebuilt.hex').read_text() == hexed, 'rebuilt.hex differs'
    print(json.dumps(dict(bytes=size, raw_equal_bytes=comparison['raw_equal_bytes'],
                          relocation_bytes=comparison['relocation_bytes'],
                          relocation_qualified=comparison['relocation_qualified'],
                          relocations=len(relocations), referent_bijection=bijective,
                          format_template_equal=templates_equal,
                          empty_table_constant_equal=empty_tables_equal,
                          call_sites_equal=native_sites == rebuilt_sites)))


if __name__ == '__main__':
    main()
