"""RE-004 #3913. Rebuild the DayRates pretty JSON writer 0x5497eb0 and bind its relocation fields.

Reads the pinned node #115 ELF only; never executes it. Objects come from build.sh (work/fees-day-rates).
python3 census.py          compare the fresh objects with census.json and bodies.bin
python3 census.py --write  regenerate census.json and bodies.bin
python3 census.py --replay replay census.json and bodies.bin against the ELF (no build needed)
"""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-004-node115-stake-discount-json-pretty')]
import fees_credit_distribution_115 as target
import verify as pretty
from byte_progress import compare, require

VA, SIZE = 0x5497eb0, 821
TWINS = [0x28b6160]
CALLS = {'serialize_entry': 0x5078020, 'serialize_key': 0x510d230, 'collect_str': 0x4fcd9a0,
         'do_reserve_and_handle': 0x5963a10}
GOT = {'memcpy': 'memcpy', 'panicking5panic': 0x1680e60, 'panic_const_add_overflow': 0x1681da0,
       'panic_const_sub_overflow': 0x1681e40, 'Error6syntax': 0x5c54800}
KEYS = {0x928f88: b'b', 0x928f87: b'n', 0x928f77: b'e'}
DAY_PRETTY = ROOT / 'research/work-items/RE-004-fees-day-pretty'
PLT32, GOTPCREL = 4, 9
RELATIVE, GLOB_DAT = 8, 6


def objects(run):
    return sorted((ROOT / 'work/fees-day-rates' / run / 'out').glob('daily.daily.*.rcgu.o'))


def frames_of(objs, symbol):
    found = []
    for obj in objs:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        idx = [i for i, s in enumerate(syms) if s[0] == symbol and s[1] == 2]
        if not idx:
            continue
        _, _, sec, value, _ = syms[idx[0]]
        eh = data[names['.eh_frame']]
        for off, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']]):
            if syms[info >> 32][2] == sec and add == value:
                length, ptr = struct.unpack_from('<II', eh, off - 8)
                cie = off - 4 - ptr
                found.append((eh[off - 8:off - 4 + length], eh[cie:cie + 24]))
    return found


def fields_of(relocs):
    rows = []
    for r in relocs:
        row = dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend'])
        if r['kind'] == PLT32:
            row['label'] = pretty.one_label(CALLS, r['symbol'])
        elif r['kind'] == GOTPCREL:
            row['label'] = pretty.one_label(GOT, r['symbol'])
        else:
            require(r["kind"] == 2 and len(r["data"]) > 0, 'unexpected relocation ' + r['symbol'][-50:])
            if r['section'].startswith('.data.rel.ro') and len(r['data']) == 24:
                row['label'] = 'location'
                row['line_col_hex'] = r['data'][16:24].hex()
            elif len(r['data']) == 1:
                row['label'] = 'key'
                row['data_hex'] = r['data'].hex()
            else:
                row['label'] = 'data'
                row['data_hex'] = r['data'].hex()
        rows.append(row)
    return rows


def validate(tools, body, dst, fields):
    read, got, dyn, dynname = tools
    result = compare(body, dst, [dict(offset=f['offset'], width=4, kind=f['kind'], addend=f['addend'],
                                      label=f['label']) for f in fields])
    require(result['relocation_qualified'], 'non-relocation difference')
    bound = []
    for f in fields:
        va = VA + f['offset'] + struct.unpack_from('<i', dst, f['offset'])[0] - f['addend']
        row = dict(f)
        if f['kind'] == PLT32:
            require(va == CALLS[f['label']], 'call destination ' + f['label'])
        elif f['kind'] == GOTPCREL:
            require(got['address'] <= va < got['address'] + got['size'], 'GOT slot outside .got')
            kind, sym, addend = dyn[va]
            want = GOT[f['label']]
            if isinstance(want, str):
                require(kind == GLOB_DAT and dynname(sym) == want, 'GOT symbol ' + f['label'])
            else:
                require(kind == RELATIVE and addend == want, 'GOT target ' + f['label'])
                row['got_target'] = addend
        elif f['label'] == 'location':
            here = read(va, 24)
            require(here[16:24].hex() == f['line_col_hex'], 'panic Location line/column')
            kind, _s, path = dyn[va]
            require(kind == RELATIVE, 'Location path pointer')
            length = struct.unpack_from('<Q', here, 8)[0]
            require(read(path, length).endswith(pretty.SER_RS), 'Location file is not serde_json/src/ser.rs')
        elif f['label'] == 'key':
            require(KEYS.get(va) == bytes.fromhex(f['data_hex']) == read(va, 1), 'key constant')
        else:
            want = bytes.fromhex(f['data_hex'])
            require(len(want) >= 4 and read(va, len(want)) == want, 'data destination')
        row['symbol_va'] = va
        bound.append(row)
    return result, bound


def build(run):
    objs = objects(run)
    require(bool(objs), 'no objects for ' + run + ': run build.sh first')
    hits = [f for f in pretty.functions(objs, 'DayRates')]
    require(len(hits) == 1, 'expected one DayRates serializer')
    return objs, hits[0]


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    frame = fs.range_of(VA)
    require(frame['start'] == VA and frame['end'] == VA + SIZE, 'FDE extent')
    for dest in list(CALLS.values()):
        require(fs.range_of(dest)['start'] == dest, 'callee FDE start')
    objs, a = build('a')
    _, b = build('b')
    require(a['body'] == b['body'] and a['relocations'] == b['relocations'], 'builds a and b differ')
    _, neg = build('neg')
    body = a['body']
    dst = img.read(VA, SIZE)
    print(hex(VA), 'DayRates', len(body), 'vs', SIZE, '(two builds agree)')
    print('negative control: RE-004-fees-day-pretty daily.rs, same flags:', len(neg['body']), 'B')
    require(len(neg['body']) != SIZE, 'negative control reproduces the target size')
    fields = fields_of(a['relocations'])
    result, bound = validate(tools, body, dst, fields)
    print(result['raw_equal_bytes'], 'raw bytes equal,', len(bound), 'fields bound:',
          ', '.join(sorted(set(f['label'] for f in bound))))
    rejected = 0
    for i in range(SIZE):
        changed = bytearray(dst)
        changed[i] ^= 1
        try:
            validate(tools, body, bytes(changed), fields)
        except (ValueError, KeyError):
            rejected += 1
            continue
        raise ValueError('undetected change at +' + str(i))
    print(rejected, 'of', SIZE, 'low-bit changes rejected')
    entry = [f for f in pretty.functions(objs, 'DayRates')]
    census = json.loads((DAY_PRETTY / 'census.json').read_text())
    bodies = (DAY_PRETTY / 'bodies.bin').read_bytes()
    rec0 = census['records'][0]
    require(rec0['start'] == 0x5078020, 'day-pretty record 0')
    prior = bodies[rec0['source_offset']:rec0['source_offset'] + rec0['compiled']]
    entry_bodies = []
    for obj in objs:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for name, kind, idx, value, size in syms:
            if kind == 2 and 'serialize_entry' in name and size == 169:
                entry_bodies.append(data[idx][value:value + size])
    require(prior in entry_bodies, 'FeeRateMap entry body differs from RE-004-fees-day-pretty')
    print('the 169 B FeeRateMap entry this body calls equals the RE-004-fees-day-pretty body of 0x5078020')
    (obj_fde, cie), = frames_of(objs, a['symbol'])
    linked = img.read(frame['fde'], len(obj_fde))
    require(obj_fde[:4] == linked[:4] and obj_fde[8:12] == bytes(4) and obj_fde[12:] == linked[12:], 'FDE program')
    require(cie == img.read(frame['fde'] + 4 - int.from_bytes(linked[4:8], 'little'), 24), 'CIE')
    print('FDE program and CIE equal (CIE pointer and initial location excluded)')
    for t in TWINS:
        tf = fs.range_of(t)
        tw = img.read(t, tf['end'] - t)
        same = len(tw) == SIZE and compare(body, tw, [dict(offset=f['offset'], width=4, kind=f['kind'],
                                                           addend=f['addend'], label=f['label'])
                                                      for f in fields])['relocation_qualified']
        print('twin', hex(t), tf['end'] - t, 'B, equal outside fields:', same, '(not credited)')
    rec = dict(start=VA, end=VA + SIZE, frame=frame, symbol=a['symbol'], compiled=len(body),
               source_offset=0, source_body_sha256=pretty.sha(body), target_body_sha256=pretty.sha(dst),
               result=result, relocations=bound, mutations_rejected=rejected,
               negative_control_bytes=len(neg['body']), object_fde=obj_fde.hex(), target_fde=linked.hex(),
               cie=cie.hex())
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE / 'daily.rs').read_bytes()),
               record=rec)
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True) + chr(10)).encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + ' differs from the fresh build')
    print('census.json and bodies.bin reproduce')


def replay():
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    doc = json.loads((HERE / 'census.json').read_text())
    rec = doc['record']
    body = (HERE / 'bodies.bin').read_bytes()
    require(doc['source_sha256'] == pretty.sha((HERE / 'daily.rs').read_bytes()), 'daily.rs digest')
    require(pretty.sha(body) == rec['source_body_sha256'] and len(body) == SIZE, 'bodies.bin')
    frame = fs.range_of(VA)
    require(frame == rec['frame'] and frame['start'] == VA and frame['end'] == VA + SIZE, 'FDE extent')
    dst = img.read(VA, SIZE)
    require(pretty.sha(dst) == rec['target_body_sha256'], 'target body')
    keep = ('offset', 'width', 'kind', 'addend', 'label', 'line_col_hex', 'data_hex')
    fields = [dict((k, f[k]) for k in keep if k in f) for f in rec['relocations']]
    result, bound = validate(tools, body, dst, fields)
    require(bound == rec['relocations'] and result == rec['result'], 'bound fields differ from census.json')
    for i in range(SIZE):
        changed = bytearray(dst)
        changed[i] ^= 1
        try:
            validate(tools, body, bytes(changed), fields)
        except (ValueError, KeyError):
            continue
        raise ValueError('undetected change at +' + str(i))
    linked = img.read(frame['fde'], len(bytes.fromhex(rec['object_fde'])))
    require(linked.hex() == rec['target_fde'], 'target FDE')
    print(hex(VA), 'DayRates replay:', result['raw_equal_bytes'], 'raw bytes equal,', len(bound),
          'fields bound,', SIZE, 'low-bit changes rejected')


if __name__ == '__main__':
    if sys.argv[1:] == ['--replay']:
        replay()
    else:
        main()
