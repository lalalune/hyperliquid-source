"""RE-004 #3913. The MessagePack FeeTracker field at 0x56795d0 in node #115."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-004-fees-day-pretty'))
from census import calls, pretty, target

support = runpy.run_path(str(HERE.parent/'RE-004-fees-optional-state/support.py'))
refs, span = support['refs'], support['span']
VA, SIZE = 0x56795d0, 1466
WINDOW_PREFIX = 'node115-fees-tracker-field-'
KEYS = {
    b'ftr': 0x929373, b'fee_schedule': 0x9290d9, b'rates': 0x928f96, b'FeeRateMapSerde': 0x929be6,
    b'tiers': 0x928f9b, b'vip': 0x929b9f, b'mm': 0x929ba2, b'referral_discount': 0x928fa0,
    b'referrer_keep': 0x928fb1, b'destination': 0x928fbe, b'Address': 0x935ee7,
    b'weigh_spot_volume_double': 0x928ff8, b'unrewarded_users': 0x4515d0,
    b'user_states': 0x9290e5, b'referrer_states': 0x9290f0, b'code_to_referrer': 0x450f00,
    b'referral_bucket_millis': 0x9290ff, b'total_fees_collected': 0x929115,
    b'total_spot_fees_collected': 0x929129, b'trials_disabled': 0x929158,
}
# Call targets observed in the discovery pass, keyed by compiler symbol fragment.
CALLEES = {
    '9write_str': 0x57cf860, '13write_map_len': 0x57ce100, '15write_array_len': 0x57ceba0,
    'newtype_structTdddd': 0x52f88e0, '7VipFees': 0x52aaa10, '5MmFee': 0x52c8930,
    '9write_f64': 0x4e380c0, '4H160': 0x52f7bf0, '4UserdE': 0x5674390,
    '18StakeDiscountTiers': 0x5679010, 'serialize_fieldb': 0x56783a0,
    '8BTreeSet': 0x52ca1d0, '8IndexMap': 0x528ece0, '13ReferrerState': 0x4da9070,
    '6String': 0x4daa060, 'serialize_fieldy': 0x56771f0, '4Ntli': 0x5678310,
    '3Ntl': 0x5673c40, '5Token': 0x56744b0,
}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r['start'] == VA and r['end'] == VA+SIZE and r['result']['relocation_qualified']
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    w = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
             label='MessagePack FeeTracker field with nested FeeSchedule',
             start=VA, end=VA+SIZE, target_body_sha256=r['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO SerializeStruct field',
             boundary_basis='Full .text FDE and post-LTO STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=SIZE,
                         body_sha256=r['source_body_sha256']),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


LITERALS = {b'expected tuple': 0x918556, b'extra_destination_fractions': 0x928fc9,
            b'stake_discount_tiers': 0x928fe4, b'tiers': 0x928f9b, b'collected_builder_fees': 0x929142}
NESTED = {'9write_str': 0x57cf860, '13write_map_len': 0x57ce100, '15write_array_len': 0x57ceba0,
          '10write_uint': 0x57d00b0, '10write_sint': 0x4e386d0, '13StakeDiscount': 0x528fff0,
          '4UserdE': 0x52c45b0, '5Token': 0x5289e40}


def check_helper(h, unit, fn, defs, tools, fs):
    read, got, dyn, _ = tools
    va = h['address']
    linked = bytearray.fromhex(h['source_hex'])
    for f, (o, k, a, sym) in zip(h['fields'], refs(unit, fn[2]), strict=True):
        assert a == -4 and linked[o:o+4] == bytes(4)
        if k == 2:
            literal = span(unit, sym) if sym[2] else span(*defs[f['symbol']])
            addr = LITERALS[literal]
            assert read(addr, len(literal)) == literal
        elif k == 9:
            assert '10to_hex_raw' in f['symbol']
            addr = 0x64e4d08
            assert got['address'] <= addr < got['address']+got['size']
            assert dyn[addr] == (8, 0, 0x2eabb50)
            f['relative_target'] = 0x2eabb50
        else:
            assert k == 4
            addr, = [v for key, v in NESTED.items() if key in f['symbol']]
            assert fs.range_of(addr)['start'] == addr
        f['symbol_va'] = addr
        struct.pack_into('<i', linked, o, addr+a-va-o)
    assert linked.hex() == h['target_hex']


def compare(run, img, fs, tools):
    read = tools[0]
    units = [pretty.parse(f.read_bytes()) for f in
             sorted((ROOT/'work/fees-tracker-field'/run).glob('user.user.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    (u, s), = [v for name, v in defs.items() if name.endswith('4user6encode')]
    name, kind, i, pos, n = s
    assert (kind, pos, n) == (2, 0, SIZE)
    src = span(u, s)
    assert src == u[1][i]
    frame = fs.range_of(VA)
    assert (frame['start'], frame['end']) == (VA, VA+SIZE)
    unwind = support['frame_check'](u, i, name, frame, tools, None)
    raw = read(VA, SIZE)
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, VA))
    assert len(ins) == 337 and sum(x.size for x in ins) == SIZE
    sites = {x.address+x.size-VA-4: x for x in ins
             if x.mnemonic == 'call' or (x.mnemonic == 'lea' and 'rip' in x.op_str)}
    fields, helpers = [], {}
    placed = bytearray(src)
    for o, k, a, sym in refs(u, i):
        assert a == -4 and src[o:o+4] == bytes(4)
        symbol = sym[0] or u[0][sym[2]]['name']
        op = sites.pop(o)
        if k == 2:
            assert op.mnemonic == 'lea'
            text = span(u, sym) if sym[2] else span(*defs[symbol])
            label = text.decode()
            dest = KEYS[text]
            assert read(dest, len(text)) == text
        else:
            assert k == 4 and op.mnemonic == 'call' and op.bytes[0] == 0xe8
            label, = [x for x in CALLEES if x in symbol]
            dest = CALLEES[label]
            unit, fn = defs[symbol[symbol.index('_R'):]]
            assert fn[1] == 2
            fr = fs.range_of(dest)
            assert fr['start'] == dest
            code = span(unit, fn)
            other = read(dest, fr['end']-dest)
            masks = [dict(offset=j, kind=t, addend=add, width=4,
                          symbol=r[0] or unit[0][r[2]]['name']) for j, t, add, r in refs(unit, fn[2])]
            h = dict(address=dest, frame=fr, symbol=fn[0], object_size=len(code), target_size=len(other),
                     object_sha256=pretty.sha(code), target_sha256=pretty.sha(other), fields=masks)
            if len(code) == len(other):
                h.update(result=pretty.compare(code, other, masks), source_hex=code.hex(), target_hex=other.hex())
                check_helper(h, unit, fn, defs, tools, fs)
            assert helpers.setdefault(label, h) == h
        fields.append(dict(offset=o, kind=k, addend=a, width=4, symbol=symbol, symbol_va=dest, label=label))
        struct.pack_into('<i', placed, o, dest+a-VA-o)
    assert not sites and set(helpers) == set(CALLEES)
    assert [f['label'].encode() for f in fields if f['kind'] == 2] == list(KEYS)
    assert [(VA+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4] == calls(img, fs, VA)
    result = pretty.compare(src, raw, fields)
    assert result['relocation_qualified'] and placed == raw
    return src, dict(start=VA, end=VA+SIZE, source_offset=0, frame=frame, unwind=unwind, symbol=name,
                     target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), source_body_sha256=pretty.sha(src),
                     result=result, relocations=fields, helpers=helpers)


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    src, r = compare('a', img, fs, tools)
    assert (src, r) == compare('b', img, fs, tools)
    print('two builds', hex(VA), hex(VA+SIZE), 'FDE', hex(r['frame']['fde']), 'CFI exact')
    print('raw', r['result']['raw_equal_bytes'], '/', SIZE, 'placed', SIZE)
    parents = target.callers(img, fs, VA)
    assert parents == [0x5480950, 0x5481900]
    r['callers'] = []
    for parent in parents:
        site, = [v for v, d in calls(img, fs, parent) if d == VA]
        r['callers'].append(dict(parent=parent, site=site))
        print('caller', hex(parent), hex(site))
    raw = bytes.fromhex(r['target_hex'])
    linked = bytearray(src)
    for f in r['relocations']:
        o = f['offset']
        struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-VA-o)
    assert linked == raw
    for f in r['relocations']:
        o = f['offset']
        print(hex(o), f['kind'], f['label'], hex(f['symbol_va']))
        changed = linked.copy()
        struct.pack_into('<i', changed, o, f['symbol_va']-VA-o-3)
        assert changed != raw
    for label, h in r['helpers'].items():
        print('helper', hex(h['address']), label, h['object_size'], h['target_size'],
              h.get('result', {}).get('relocation_qualified', 'extent mismatch'), 'fields', len(h['fields']))
    for bit in range(8*SIZE):
        trial = linked.copy()
        trial[bit//8] ^= 1 << (bit%8)
        assert trial != raw
    for delta in (-1, 1):
        assert img.read(VA+delta, SIZE) != raw
    masks = {o for f in r['relocations'] for o in range(f['offset'], f['offset']+4)}
    read, got, dyn, dynname = tools
    hits = []
    for va, end in zip(fs.starts, fs.starts[1:]):
        if end-va < SIZE or read(va, 32) != src[:32]:
            continue
        if all(i in masks or a == b for i, (a, b) in enumerate(zip(read(va, SIZE), src))):
            if fs.range_of(va)['end'] == va+SIZE:
                hits.append(va)
    print('indexed candidates with matching FDE', *map(hex, hits))
    assert hits == [VA]
    corrupt = sorted(set(KEYS.values()) | set(LITERALS.values()) | {0x64e4d08, r['frame']['fde']+16})
    for addr in corrupt:
        def modified(start, n):
            data = bytearray(read(start, n))
            if start <= addr < start+n:
                data[addr-start] ^= 1
            return bytes(data)
        altered = dyn.copy()
        if addr == 0x64e4d08:
            altered[addr] = (8, 0, 0x2eabb58)
        try:
            compare('a', img, fs, (modified, got, altered, dynname))
        except AssertionError:
            continue
        raise ValueError(hex(addr))
    print('rejected', len(r['relocations']), 'shifted bindings', 8*SIZE, 'bit flips',
          len(corrupt), 'data and CFI changes and two shifted extents')
    doc = dict(records=[r], target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'field.rs').read_bytes()))
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', src)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
