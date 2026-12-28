"""Three questions about sources behind fields of transport (#3911), answered from #115, the registry and committed packets:

1. predictions.tsv: why 46 blind predictions of the read-fields waves name another address than #115.
2. statics.tsv: which function of #115 is behind each data operand whose compiled object reaches a function with another body.
3. rows.json: the bodies of three closures whose registry rows reused the body of another function.

--write makes the files, --check compares them, --self-test corrupts inputs.
"""
import csv
import hashlib
import io
import json
import lzma
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import closure  # noqa: E402

ITEMS = closure.ITEMS
AUDIT = ITEMS / 'RE-001-node115-operand-content-audit/findings.tsv.xz'
WAVE = ITEMS / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1'
ROWS = (0x26a4020, 0x26a40c0, 0x26a4140)
# Part of a compiled symbol -> part of the label under which the registry has the function that #115 calls (lower case).
NAMES = (('drop_in_place$LT$std..io..error..Error$GT$', 'drop_in_place$lt$std..io..error..error$gt$'), ('9flush_buf', 'flush_buf'),
         ('list11Rx$LT$T$GT$3pop', 'list11rx$lt$t$gt$3pop'), ('anyhow..Error$GT$3msg', 'anyhow m'))
# The error closures have one symbol per reader or writer; which one a field calls shows in its text.
CLOSURES = {(0x47735e0, 565): 'json failure closure', (0x47735e0, 741): 'rmp failure closure', (0x4773b90, 682): 'savep path'}
OBSERVER_FREES = {0x28, 0x30, 0x40, 0x48, 0x60, 0x68, 0x98, 0x148}


def offsets(image, start):
    """Offsets from the argument that a drop function uses."""
    import capstone
    md, out = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), set()
    for i in md.disasm(image.read(start, image.starts[start]), start):
        text = i.op_str
        for base in ('rdi + ', 'rbx + '):
            if base in text:
                out.add(int(text.split(base)[1].split(']')[0], 16))
        if i.mnemonic == 'add' and text.startswith('rbx, '):
            out.add(int(text[5:], 16))
    return out


def reason(world, start, offset, symbol, real, kind, guess, other):
    """Why the prediction is no sign of a wrong source, or None."""
    image = world.image
    if kind == other == 'function':
        if guess in image.copies(real):
            return 'another copy: equal outside relocation fields'
        labels = ' '.join(w['label'].lower() for w in world.code.get(real, []))
        for part, name in NAMES:
            if part in symbol and name in labels:
                return 'another compiled form: the registry has the function of #115 under the same name'
        if 'bserver$GT$' in symbol and offsets(image, real) == OBSERVER_FREES:
            return 'another function: that of #115 frees the fields of Observer'
        if CLOSURES.get((start, offset), '?') in labels:
            return 'another closure: that of #115 is the one with the text of the source'
    elif kind == other and kind in closure.DATA:
        window = world.cover(real)
        size = window['address'] + window['size'] - real if window else 0
        if size > 0 and image.read(real, size) == image.read(guess, size) and all(
                image.relative(real + k) == image.relative(guess + k) for k in range(size)):
            return 'an equal object: same bytes and pointers'
    return None


def operand(world, start, offset):
    code = world.image.read(start, world.image.starts[start])
    _, after, _ = closure.engine.decode(code, start)[0][offset]
    return start + after + struct.unpack_from('<i', code, offset)[0], after - offset


def wrong():
    for folder in sorted(ITEMS.glob(closure.PREDICTED + '*')):
        for r in json.loads((folder / 'records.json').read_text(encoding="utf-8"))['windows']:
            yield from ((int(r['start'], 16), x) for x in r['fields'] if x.get('equal') is False)


def predictions(world):
    out = []
    for start, x in wrong():
        va, tail = operand(world, start, x['offset'])
        real, kind = closure.destination(world, va)
        guess, other = closure.destination(world, x['value'] + tail)
        out.append([hex(start), x['offset'], x['rule'], hex(real), hex(guess), reason(world, start, x['offset'], x['symbol'], real, kind, guess, other) or 'open'])
    return sorted(out, key=lambda r: (int(r[0], 16), r[1]))


def statics(world):
    text = io.StringIO(lzma.open(AUDIT, 'rt').read())
    later = [{'window': w['start'], 'field': x['offset'], 'class': x['class'], 'note': x['note']}
             for w in json.loads(closure.CONTENTS.read_text(encoding="utf-8"))['windows'] for x in w['fields']]
    counted, out = {hex(a) for a, _, _ in world.counted}, []
    for r in [*csv.DictReader(text, delimiter='\t', quoting=csv.QUOTE_NONE), *later]:
        borrowed = r.get('basis') == closure.BORROWED
        if r['window'] not in counted or not borrowed and (r['class'] != 'differs' or 'function body' not in r['note']):
            continue
        place = 0 if borrowed else int(r['note'].split(':')[0])
        start, offset = int(r['window'], 16), int(r['field'])
        static = closure.destination(world, operand(world, start, offset)[0])[0]
        function = world.image.relative(static + place)
        windows = [w for w in world.code.get(function, []) if w['end'] - w['start'] == world.image.starts[function]]
        state = {world.state(w) for w in windows}
        state = state.pop() if len(state) == 1 else 'no window of its extent' if not state else 'several'
        evidence = windows[0]['evidence'].split('/')[2] if state in ('raw-equal', 'equal outside fields') else ''
        if state not in ('raw-equal', 'equal outside fields'):
            state = 'not matched'
        out.append([r['window'], offset, hex(static), place, hex(function), state, evidence])
    unique = {tuple(r) for r in out}      # both tables may have the same operand
    return sorted(unique, key=lambda r: (int(r[0], 16), r[1]))


def bodies(world, blob=None):
    """Wave 1's bodies of ROWS, whose fields were all placed without reading the windows."""
    blob, at, out = blob or (WAVE / 'placed.bin').read_bytes(), 0, []
    for n, r in enumerate(json.loads((WAVE / 'records.json').read_text(encoding="utf-8"))):
        start, size = int(r['start'], 16), r['bytes']
        if start in ROWS:
            body = blob[at:at + size]
            if size != world.image.starts[start] or body != world.image.read(start, size):
                raise SystemExit(f'{start:#x}: the body of wave 1 differs from #115')
            if any(x['rule'] == 'read' for x in r['fields']):
                raise SystemExit(f'{start:#x}: a field of wave 1 is read')
            out.append({'start': hex(start), 'end': hex(start + size), 'raw_equal_bytes': size, 'path': str((WAVE / 'placed.bin').relative_to(ITEMS.parents[1])),
                        'offset': at, 'body_sha256': hashlib.sha256(body).hexdigest(), 'records': str((WAVE / 'records.json').relative_to(ITEMS.parents[1])),
                        'record': n, 'fields': [[x['offset'], hex(operand(world, start, x['offset'])[0]), x['rule']] for x in r['fields']], 'read_from_115': []})
        at += size
    return {'target_sha256': closure.engine.SHA256, 'windows': sorted(out, key=lambda w: int(w['start'], 16))}


def table(head, rows):
    return '\t'.join(head) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in rows)


def files(world):
    return {'predictions.tsv': table(('window', 'field', 'rule', 'in #115', 'predicted', 'reason'), predictions(world)),
            'statics.tsv': table(('window', 'field', 'static', 'pointer at', 'function', 'compared', 'evidence'), statics(world)),
            'rows.json': json.dumps(bodies(world), indent=1) + '\n'}


def self_test(world):
    def refused(what, bad):
        print(('refused: ' if bad else 'NOT refused: ') + what)
        return bad
    good, image = True, world.image
    for real, guess, symbol, what in ((0x581a100, 0x2cce5f0, 'x', 'another compiled form without a known name'), (0x4770830, 0x47702a0, 'Observer$GT$', 'a drop of another type for Observer'),
                                      (0x47739c0, 0x50dd610, 'closure', 'a closure at a call without a recorded text')):
        good &= refused(what, reason(world, 0, 0, symbol, real, 'function', guess, 'function') is None)
    good &= refused('two constants with other bytes', reason(world, 0, 0, 'x', 0x43dbe3, '.rodata', 0x43aa89, '.rodata') is None)
    blob = bytearray((WAVE / 'placed.bin').read_bytes())
    blob[1197 + 52] ^= 1
    try:
        bodies(world, bytes(blob))
        good &= refused('one changed byte in a body of wave 1', False)
    except SystemExit:
        good &= refused('one changed byte in a body of wave 1', True)
    return good


def main():
    world, mode = closure.World(), sys.argv[1:]
    made = files(world)
    if '--write' in mode:
        for name, text in made.items():
            (HERE / name).write_text(text, encoding="utf-8")
    bad = [name for name, text in made.items() if (HERE / name).read_text(encoding="utf-8") != text]
    why = [line.split('\t')[5].split(':')[0] for line in made['predictions.tsv'].splitlines()[1:]]
    print('wrong predictions:', {k: why.count(k) for k in sorted(set(why))})
    how = [line.split('\t')[5] for line in made['statics.tsv'].splitlines()[1:]]
    print('operands to objects whose function has another body in the harness; the function of #115 is:', {k: how.count(k) for k in sorted(set(how))})
    print('bodies of wave 1:', len(json.loads(made['rows.json'])['windows']), 'equal to #115, no field read')
    if bad:
        print('stale:', *bad)
    ok = not bad and (self_test(world) if '--self-test' in mode else True)
    raise SystemExit(0 if ok else 1)


if __name__ == '__main__':
    main()
