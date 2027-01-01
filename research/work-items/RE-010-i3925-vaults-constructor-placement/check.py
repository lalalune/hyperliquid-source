"""RE-010 #3925. Vault constructor placement with the entire caller held out."""
import argparse
import io
import json
import runpy
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

WORK = Path('research/work-items')
DROP = WORK/'RE-010-i3925-vaults-drop-placement'
OLD = WORK/'RE-007-node115-vaults-identity-batch-2'
HERE = WORK/'RE-010-i3925-vaults-constructor-placement'
lib = runpy.run_path(str(DROP/'check.py'))
v, one, ctor = lib['v'], lib['one'], lib['CTOR']


def predict(data, fdes, result, labels):
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name('.rela.dyn')
    sym = elf.get_section(rela['sh_link'])
    dest = lib['predict'](data, fdes, labels)
    dest['memcpy'] = one(p for p, info, add in struct.iter_unpack('<QQq', rela.data())
                         if info & 0xffffffff == 6 and not add and sym.get_symbol(info >> 32).name == 'memcpy')
    core = min(a for a in fdes if a > ctor)
    assert fdes[core]['end'] - core == 2769
    dest['deposit'] = one(p for p, d in lib['relatives'](data).items() if d == core)
    candidates = {}
    for n, name in [(367, 'vault'), (363, 'output')]:
        _, body, slots, _ = result[n]
        hits = v.masked_hits(data, body, slots)
        assert len(hits) == 5 and all(fdes[h]['end'] == h+n for h in hits)
        candidates[name] = hits
        dest[name] = one(h for h in hits if abs(ctor-h) == min(abs(ctor-x) for x in hits))
    ro = elf.get_section_by_name('.rodata')
    for r in result[1253][2]:
        if r['kind'] != 2:
            continue
        key = bytes.fromhex(r['rodata_bytes'])
        hits = []
        i = ro.data().find(key)
        while i >= 0:
            hits.append(ro['sh_addr']+i)
            i = ro.data().find(key, i+1)
        if len(key) == 16:
            assert key == struct.pack('<dd', 20., 86400.)
            dest['lockup'] = one(hits)
        else:
            assert key == struct.pack('<d', .1) and len(hits) == 4
            candidates['rate'] = hits
            # Independent f64 load in the fee scaling FDE.
            assert fdes[0x44896f0]['end'] == 0x448a362
            ins = 0x44897df
            assert v.va_bytes(data, ins, 4) == bytes.fromhex('f20f1005')
            dest['rate'] = lib['rel32'](data, ins+4)+4
            assert dest['rate'] in hits
    return dest, candidates


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert len({p.resolve() for p in args.dirs}) == 2
    first = lib['build'](args.dirs[0])
    assert first == lib['build'](args.dirs[1])
    mem, result, labels = first[:3]
    name, body, slots, src = result[1253]
    data = v.load_target()
    print(v.TARGET_SHA256, 'two equal builds', v.sha(mem))
    fdes = lib['extents'](data)
    doc = json.loads((OLD/'windows.json').read_bytes())
    w, = doc['windows']
    assert ctor == w['start'] and w['end'] == fdes[ctor]['end'] == ctor+1253
    assert w['source']['body_sha256'] == v.sha(body) and (OLD/'bodies.bin').read_bytes() == body
    assert doc['relocations'][0] == [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in slots]
    assert v.masked_hits(data, body, slots) == [ctor]
    text = lib['section'](data, '.text')
    i = text['sh_offset']+ctor-text['sh_addr']
    blank = bytearray(data)
    blank[i:i+1253] = bytes(1253)
    dest, choices = predict(bytes(blank), fdes, result, labels)
    assert (dest, choices) == predict(data, fdes, result, labels)
    names = {'_rjem_sdallocx': 'free', '_Unwind_Resume': 'resume', 'memcpy': 'memcpy',
             '.text.'+result[367][0]: 'vault', '.text.'+result[363][0]: 'output'}
    for r in slots:
        s = r['symbol']
        if 'panic_in_cleanup' in s:
            names[s] = 'panic'
        elif '5vault7deposit' in s:
            names[s] = 'deposit'
        elif r['kind'] == 2:
            names[s] = {16: 'lockup', 8: 'rate'}[len(bytes.fromhex(r['rodata_bytes']))]
    fields = [dict(r, role=names[r['symbol']]) for r in slots]
    assert len(fields) == 14
    raw = v.va_bytes(data, ctor, 1253)
    code = lib['place'](body, fields, ctor, dest)
    assert raw == code and v.sha(code) == w['target_body_sha256']
    for k, hits in choices.items():
        print(k, list(map(hex, hits)), 'selected', hex(dest[k]))
        for h in hits:
            if h != dest[k]:
                assert lib['place'](body, fields, ctor, dict(dest, **{k: h})) != raw
    for r in fields:
        wrong = [dict(x, role='wrong') if x is r else x for x in fields]
        assert lib['place'](body, wrong, ctor, dict(dest, wrong=dest[r['role']]+1)) != raw
        print(hex(ctor+r['offset']), r['role'], hex(dest[r['role']]))
    assert code != raw[:-1] and code != v.va_bytes(data, ctor+1, 1253)
    assert all(code != raw[:i]+bytes([raw[i]^1])+raw[i+1:] for i in range(1253))
    before = sum(x == y for x, y in zip(body, raw))
    unwind = lib['unwind'](mem, src, data, fdes[ctor], dest)
    print(hex(ctor), hex(ctor+1253), 'raw', before, '->', len(code), 'FDE', hex(fdes[ctor]['fde']),
          'LSDA', len(unwind['lsda'])//2, 'B')
    print('Blanked caller, 11 wrong choices, 14 wrong fields, shifted, short and 1253 flips checked')
    record = dict(target_sha256=v.TARGET_SHA256, start=ctor, end=ctor+1253, symbol=name,
                  source_sha256=v.sha(body), placed_sha256=v.sha(code), before=before, after=len(code),
                  fields=fields, choices=choices, predictions=dest, frame=fdes[ctor], unwind=unwind)
    for key, value in [('records.json', (json.dumps(record, indent=1, sort_keys=True)+'\n').encode()), ('placed.bin', code)]:
        if args.write:
            (HERE/key).write_bytes(value)
        assert (HERE/key).read_bytes() == value


if __name__ == '__main__':
    main()
