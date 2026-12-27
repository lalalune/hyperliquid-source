"""Point 3: the relocation fields that the registry chain of a counted window records, against #115. Used by operands.py; new code, MIT.

placed.tsv has one row per registered window of the list. `fields` is offset:type of every relocation of the newest record in the chain of the row that
lists relocations (a filled row drops them; its prior candidate keeps them). A field is good if it is an operand of #115 that can carry the type
(engine.allowed) and its destination is of the kind the type needs (engine.judge): both from RE-001-node115-relocation-engine.
"""
import collections, csv
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEAD = 'start bytes window record fields good problems'.split()
NAMES = {'PC32': 2, 'PLT32': 4, 'GOTPCREL': 9, 'TLSGD': 19, 'TLSLD': 20, 'DTPOFF32': 21, 'GOTTPOFF': 22, 'TPOFF32': 23, 'GOTPCRELX': 41, 'REX_GOTPCRELX': 42}


def kind(x):
    v = x.get('kind', x.get('type'))
    return NAMES.get(str(v).upper().removeprefix('R_X86_64_'), v) if not isinstance(v, int) else v


def recorded(files, w):
    """(packet of the record, [relocation]) of the newest record that lists relocations"""
    for row in files.chain(w):
        got = files.fields(row.get('relocations'))[0] if row.get('relocations') else []
        if got:
            ref = row['relocations']
            path = ref['path'] if isinstance(ref, dict) else row.get('evidence', '')
            return path.removeprefix('research/work-items/').split('/')[0], [dict(offset=x['offset'], kind=kind(x), **({'relaxation': x['relaxation']} if 'relaxation' in x else {})) for x in got]
    return '', []


def judged(engine, image, start, size, fields):
    """-> [(offset, reason)] of the fields that are not good"""
    operands, listing = engine.decode(image.read(start, size), start)
    blocks, bad = {n[0] for n in listing}, []
    paired = {x['offset'] + 8 for x in fields if x['kind'] == 19}
    for x in fields:
        off, op = x['offset'], operands.get(x['offset'])
        if x['offset'] in paired:
            x = x | {'tls_pair': 'yes'}
        if x['kind'] == 19:
            why = '' if off + 8 in {y['offset'] for y in fields} else 'TLSGD without a paired field'
        elif op is None:
            why = 'not a four-byte operand of #115'
        elif not engine.allowed(x, op[0], op[2]):
            why = 'type %s on a %s operand of %s' % (x['kind'], op[0], op[2])
        else:
            got = engine.judge(image, start, listing, x, op[0], op[1] - off, blocks)
            why = got if isinstance(got, str) else ''
        if why:
            bad.append((off, why))
    return bad


def pack(fields):
    return ' '.join('%d:%s%s' % (x['offset'], x['kind'], '=' + x['relaxation'] if 'relaxation' in x else '') for x in fields)


def unpack(text):
    out = []
    for t in text.split():
        t, _, relaxation = t.partition('=')
        o, k = t.split(':')
        out.append(dict(offset=int(o), kind=int(k) if k.isdigit() else k, **({'relaxation': relaxation} if relaxation else {})))
    return out


def line(engine, image, start, size, name, record, fields):
    bad = judged(engine, image, start, size, fields)
    return ['%#x' % start, str(size), name, record, pack(fields), str(len(fields) - len(bad)), '; '.join('+%d %s' % x for x in bad)]


def collect(engine, files, W):
    image = engine.Image()
    rows = [line(engine, image, w['start'], w['end'] - w['start'], w['id'], *recorded(files, w)) for w in sorted(W, key=lambda w: w['start'])]
    (HERE / 'placed.tsv').write_text('\t'.join(HEAD) + '\n' + ''.join('\t'.join(r) + '\n' for r in rows))
    print(totals(rows))


def totals(rows):
    c = collections.Counter()
    for r in rows:
        n = len(r[4].split())
        c.update({'windows': 1, 'windows without a relocation record': not n, 'fields': n, 'good fields': int(r[5]), 'windows with a field that is not good': bool(r[6])})
    return dict(c)


def check(engine):
    image = engine.Image()
    with (HERE / 'placed.tsv').open() as f:
        rows = [list(r.values()) for r in csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE)]
    for r in rows:
        if line(engine, image, int(r[0], 16), int(r[1]), r[2], r[3], unpack(r[4])) != r:
            raise SystemExit('placed: %s: another verdict' % r[0])
    print('placed: ' + str(totals(rows)))
    n = 0
    for r in rows:
        fields = unpack(r[4])
        if fields and not r[6]:
            fields[0]['offset'] += 1
            if not judged(engine, image, int(r[0], 16), int(r[1]), fields):
                raise SystemExit('placed: control accepted: a field moved by one byte at ' + r[0])
            n += 1
    print('controls: a field moved by one byte is refused in each of %d windows' % n)
