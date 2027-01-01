#!/usr/bin/env python3
"""Compare the two decoders of functions.json with a fresh build of their committed harness and record every relocation field.

  functions.py OBJECTS START [OBJECTS START...]   OBJECTS is a directory of ThinLTO objects, START a node address; writes functions.json
                                                  and functions.bin

A pair is accepted when length and all bytes outside the relocation fields are equal. Each field is then resolved in the node: a data
object must be equal as a whole (compare.py of RE-002-node115-data-objects); for a call the callee's body is compared too.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun', HERE.parent / 'RE-002-node115-data-objects-rerun/rerun.py')
rerun = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rerun)
compare, objects, scan = rerun.compare, rerun.objects, rerun.scan


def fields(c, obj, s, va):
    t, sec, value = c.t, s[3], s[4]
    out = []
    for off, typ, sym, add in sorted(r for r in obj.rela(sec) if value <= r[0] < value + s[5]):
        o = off - value
        place = va + o + struct.unpack_from('<i', t.start[va], o)[0] - add
        home, s2 = c.resolve(obj, sym)
        got = typ in (9, 41, 42) and t.start[va][o - 2:o] == obj.body(sec)[off - 2:off]
        row = {'offset': o, 'kind': typ, 'width': 4, 'addend': add}
        if got:
            row['got'] = place
            place = t.rel[place][2]
        if home is None:
            state, target = 'import', place
        elif home.secs[s2[3]][2] & objects.EXEC:
            target = place + (add if s2[1] == 3 else 0) + (4 if s2[1] == 3 and not got else 0)
            fn = c.function(home, s2[3], s2[4] + (target - place))
            state = 'open' if fn is None else 'equal body' if t.equal_at(*fn, target) else 'different body'
        else:
            use = 0 if got else t.operand(va + o) - place
            target, state = place + use, c.symbol(obj, sym, use, place, (obj, sec, va - value)) + ' data'
        row.update(target=target, symbol=s2[0][:160], state=state)
        out.append(row)
    return out


def main(argv):
    target = compare.Target(scan.Node())
    doc, blob = {'target_sha256': scan.SHA256, 'functions': []}, b''
    for path, start in zip(argv[::2], argv[1::2]):
        va = int(start, 16)
        c = rerun.Capture(target, path)
        for obj in objects.load([Path(path)]):
            c.add(obj)
        found = []
        for obj in c.objs:
            for _, s in obj.funcs:
                if obj.secs[s[3]][2] & objects.EXEC and s[5] == len(target.start[va]):
                    rows = [r for r in obj.rela(s[3]) if s[4] <= r[0] < s[4] + s[5]]
                    body = obj.body(s[3])[s[4]:s[4] + s[5]]
                    if target.equal_at(body, compare.spans(rows, s[4], s[5]), va):
                        found.append((obj, s, bytes(body)))
        obj, s, body = found[0]
        rows, node = fields(c, obj, s, va), target.start[va]
        doc['functions'].append({'start': va, 'end': va + len(node), 'symbol': s[0], 'candidates': len(found), 'offset': len(blob),
                                 'body_sha256': hashlib.sha256(body).hexdigest(), 'target_sha256': hashlib.sha256(node).hexdigest(),
                                 'raw_equal_bytes': sum(a == b for a, b in zip(body, node)), 'relocations': rows})
        blob += body
        states = {}
        for r in rows:
            states[r['state']] = states.get(r['state'], 0) + 1
        print(hex(va), len(node), 'raw equal', doc['functions'][-1]['raw_equal_bytes'], 'fields', len(rows), states)
        for r in rows:
            if r['state'] not in ('equal body', 'equal data'):
                print('   ', hex(r['offset']), r['state'], hex(r['target']), r['symbol'])
    (HERE / 'functions.bin').write_bytes(blob)
    (HERE / 'functions.json').write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n')


if __name__ == '__main__':
    main(sys.argv[1:])
