#!/usr/bin/env python3
"""Capture unlinked Linux compiler sections, names, literals and unwind records."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from unwind_compare_115 import Object, require


def capture(path, patterns):
    image = Object(path.read_bytes())
    functions = list(image.functions())
    result = {}
    for tag, pattern in patterns.items():
        hits = [q for q in functions if any(pattern in n for n in q[0])]
        require(len(hits) == 1, f'{tag}, {len(hits)} compiler matches')
        names, sh, pos, n = hits[0]
        raw, _ = image.body(sh, pos, n)
        refs, literals = [], {}
        for at, (kind, sym, addend) in sorted(image.relocations(sh).items()):
            if not pos <= at < pos+n:
                continue
            k = at-pos
            ref = image.symbol(sym)
            refs.append([k, kind, addend, ref])
            if kind == 2 and tag in ('display','contains','guard','print','eprint'):
                _, _, sec, off, size = image.syms[sym]
                if tag == 'display' and sec == 0:
                    source = provider(ref)
                    literals[k] = dict(kind='literal', raw=source.hex())
                    continue
                origin = image.section_name(sec)
                off += addend+4
                data = image.section(sec)
                if '.rodata' in origin:
                    b = data[off:off+(size or 128)]
                    literals[k] = dict(kind='literal', raw=b.hex())
                elif '.data.rel.ro' in origin:
                    fmt, p, delta = image.relocations(sec)[off]
                    _, _, sec2, start, _ = image.syms[p]
                    length = int.from_bytes(data[off+8:off+16], 'little')
                    src = image.section(sec2)[start+delta:start+delta+length]
                    require(len(src) == length and fmt == 1, 'Location relocation')
                    literals[k] = dict(kind='location', name=src.decode(), tail=data[off+8:off+24].hex())
        f = image.frame(sh, pos)
        frame = {k: (v.hex() if isinstance(v, bytes) else v)
                 for k,v in f.items() if k in ('range','cfa','cie','personality','lsda','types')}
        result[tag] = dict(raw=raw.hex(), fields=refs, sha256=sha256(raw).hexdigest(),
                           names=names, frame=frame, literals=literals)
    return dict(object_sha256=sha256(image.data).hexdigest(), records=result)


base = Path(sys.argv[1])
other, = sorted(base.glob('probe.core-*.rcgu.o.rcgu.o'))
core = Object(other.read_bytes())


def provider(name):
    (section, pos, size), = [(sec, value, n) for idx, _, sec, value, n in core.syms
                            if core.text(idx) == name and sec and n]
    return core.section(section)[pos:pos+size]



obj, = sorted(base.glob('probe.probe.*rcgu.o'))
result = dict(
    probe=capture(obj, dict(contains='15is_contained_in', next='Searcher10next_match',
                            simd='13simd_contains', display='core..fmt..Display$GT$3fmt')),
    std=capture(base/'std.o', dict(guard='8BufGuardNt', guard_drop='8BufGuardEBT_',
                                   print='5stdio6__print', stdout='5stdio6stdout',
                                   eprint='5stdio7__eprint', init='B2V_6stdout0E0zEB7_',
                                   cleanup='B2V_7cleanup0E0zEB7_',
                                   boundary='21check_public_boundary9slow_path',
                                   integer='3numjNtB7_5Debug3fmt', write_fmt='5stdioRNtB5_6StdoutNtB7_5Write9write_fmt')),
    core=capture(base/'core.o', dict(u8='3num3imphNtB6_7Display3fmt', usize='3num3impjNtB9_7Display3fmt',
                                     fmt='4core3fmt5write', utf8='9Utf8ErrorNtNtB8_3fmt7Display3fmt', search='11StrSearcher3new',
                                     bounds='18panic_bounds_check', index_fail='16slice_index_fail')))
result['probe']['literal_object_sha256'] = sha256(other.read_bytes()).hexdigest()
print(json.dumps(result, indent=1, sort_keys=True))
