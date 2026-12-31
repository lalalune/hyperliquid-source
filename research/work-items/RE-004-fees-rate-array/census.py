"""RE-004 #3913. Test array and tuple serde lowerings against the fee entry's callee."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent/'RE-004-fees-day-pretty'
spec = importlib.util.spec_from_file_location('fee_day_pretty', BASE/'census.py')
day = importlib.util.module_from_spec(spec)
spec.loader.exec_module(day)
pretty, target = day.pretty, day.target
WINDOW_PREFIX = 'node115-fees-rate-array-'
VA, SIZE = 0x543c650, 2032
UNIT = dict(start=VA, length=SIZE, twins=[0x2701e20, 0x35c2420])


def build_delta(records, bodies_sha, census_sha):
    r, = records
    prefix = HERE.relative_to(ROOT).as_posix()
    data, evidence = prefix+'/bodies.bin', prefix+'/census.json'
    assert r['start'] == VA and r['end'] == VA+SIZE
    w = dict(id=WINDOW_PREFIX+'543c650', target='node115', component='fees',
             dependency='vendored-crates', start=VA, end=VA+SIZE,
             label='serde_json pretty serialization of fee map [f64; 4]',
             target_body_sha256=r['target_body_sha256'],
             source_kind='Rust 1.95.0 serde_json 1.0.154 and serde_core 1.0.229',
             boundary_basis='Complete .text FDE and serialize_rates STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=SIZE, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    return dict(windows=[w], evidence_sha256={data:bodies_sha, evidence:census_sha})


def extract(run, parent):
    obj = day.objects(run)
    # Select through the matching entry's actual relocation, independent of callee length.
    caller, rels, _ = obj[parent['symbol']]
    assert pretty.sha(caller) == parent['source_body_sha256']
    entry_call, = [r for r in rels if r['offset'] == 91]
    assert entry_call['kind'] == 4 and entry_call['addend'] == -4
    sym = entry_call['symbol']
    assert 'serialize_rates' in sym
    body, rels, frames = obj[sym]
    return sym, body, rels, frames


def location(run, section):
    matches = []
    for obj in (ROOT/'work/fees-day-pretty'/run).glob('daily.daily.*.rcgu.o'):
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        if section not in names:
            continue
        here = data[names[section]]
        assert len(here) == 24
        (off, info, add), = struct.iter_unpack('<QQq', data[names['.rela'+section]])
        assert off == 0 and info & 0xffffffff == 1
        _, _, idx, pos, _ = syms[info >> 32]
        n = struct.unpack_from('<Q', here, 8)[0]
        path = data[idx][pos+add:pos+add+n]
        assert path.endswith(b'serde_json-1.0.154/src/ser.rs')
        matches.append(here)
    result, = matches
    return result


def main():
    assert __debug__
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    frame = fs.range_of(VA)
    assert frame['start'] == VA and frame['end'] == VA+SIZE
    assert target.callers(img, fs, VA) == [0x5078020]
    assert (0x507807a, VA) in day.calls(img, fs, 0x5078020)
    parent = json.loads((BASE/'census.json').read_bytes())['records'][0]
    assert parent['start'] == 0x5078020 and parent['value_writer']['target'] == frame
    assert parent['target_body_sha256'] == pretty.sha(img.read(0x5078020,169))
    full = extract('array-a', parent)
    assert full == extract('array-b', parent)
    sym, body, rels, frames = full
    assert len(body) == SIZE and len(rels) == 35
    assert extract('array-high', parent)[1] == body
    neg = extract('tuple-high', parent)[1]
    assert len(neg) == 2038 and neg != body
    copied = day.objects('copy')
    assert copied[sym][0] == body
    caller = day.objects('array-a')[parent['symbol']][0]
    alternative = copied[parent['symbol']][0]
    diff = [i for i, (x, y) in enumerate(zip(caller, alternative, strict=True)) if x != y]
    assert len(caller) == 169 and diff == [70,71,72,73,74,76,77,78,79,80,81,82,83]
    print('whole-array copy preserves callee but changes caller bytes', diff)
    print('0x5078020 +91 PLT32 ->', sym, 'at', hex(VA), 'two builds agree')
    print('threshold 400: array', len(body), 'identical, tuple', len(neg), 'rejected')
    loc, = [r for r in rels if r['kind'] == 2]
    loc['data'] = location('array-a', loc['section'])
    assert loc['data'] == location('array-b', loc['section'])
    pretty.GOT = dict(pretty.GOT, write_to_zmij_buffer=0x5d0e4c0)
    starts = {0x5963a10, 0x5d0e4c0, 0x1681da0}
    for addr in starts:
        assert fs.range_of(addr)['start'] == addr
    fields = pretty.fields_of(rels)
    assert Counter(f['label'] for f in fields) == dict(do_reserve_and_handle=20, memcpy=9,
        write_to_zmij_buffer=4, location=1, panic_const_add_overflow=1)
    dst, result, bound = pretty.check_window(tools, starts, UNIT, body, fields)
    placed = bytearray(body)
    for f, r in zip(bound, rels, strict=True):
        off = f['offset']
        assert f['addend'] == -4 and body[off:off+4] == bytes(4)
        want = dict(do_reserve_and_handle=0x5963a10, memcpy=0x64df508, write_to_zmij_buffer=0x64e13d0,
                    location=0x64ab5e8, panic_const_add_overflow=0x64df520)[f['label']]
        assert f['symbol_va'] == want
        f['symbol'] = r['symbol'].split('.llvm.')[0]
        struct.pack_into('<i', placed, off, want-VA-off-4)
    assert placed == dst
    (obj, cie), = frames
    fde = frame['fde']
    linked = img.read(fde, len(obj))
    assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
    assert cie == img.read(fde+4-int.from_bytes(linked[4:8], 'little'), 24)
    print(result['raw_equal_bytes'], 'raw of', SIZE, '35 fields bound, CIE/CFI equal,',
          SIZE, 'low-bit changes rejected')
    print('zmij f64 operand offsets', [f['offset'] for f in bound if f['label']=='write_to_zmij_buffer'])
    pretty.twin_report(tools, {t:fs.range_of(t)['end'] for t in UNIT['twins']}, UNIT, bound)
    record = dict(source_offset=0, start=VA, end=VA+SIZE, frame=frame, target_hex=dst.hex(), symbol=sym,
                  source_body_sha256=pretty.sha(body), target_body_sha256=pretty.sha(dst),
                  relocations=bound, result=result, object_fde=obj.hex(), target_fde=linked.hex(),
                  cie=cie.hex(), tuple_high_hex=neg.hex(), copy_caller_hex=alternative.hex(), caller=parent['symbol'])
    doc = dict(target_sha256=target.SHA256, records=[record],
               source_sha256=pretty.sha((ROOT/'work/fees-day-pretty/array.rs').read_bytes()))
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
