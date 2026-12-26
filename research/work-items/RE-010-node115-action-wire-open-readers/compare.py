#!/usr/bin/env python3
"""How far are the nearest compiled bodies from their functions of node #115?

  compare.py [--check]              recompute results.json from bodies.bin and the node, and run the controls
  compare.py --objects KEY=DIR...   also take the bodies from fresh objects and compare them with the stored ones (KEY: gas, multisig)
  compare.py --objects ... --write  store bodies.bin, cases.json and results.json

Neither body is a match. The node and the objects are read as data and never run or linked. Needs capstone.
"""
import difflib
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get('HL_ROOT', HERE.parents[2]))
sys.path.insert(0, str(ROOT / 'tools'))
from unwind_compare_115 import FIELDS, Object, load_target, program_end, require  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# key: (node start, end, what the compiled symbol holds)
FUNCTIONS = {'gas': (0x46c6460, 0x46c6747, r'GasAuctionChange.*Deserialize11deserialize.*StrRead'),
             'multisig': (0x20f00b0, 0x20f128a, r'ContentDeserializer.*deserialize_struct')}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def rows(code):
    """Instructions without `nop`; branch and call targets and rip offsets left out."""
    out = []
    for i in CS.disasm(code, 0):
        if i.mnemonic != 'nop':
            args = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip', i.op_str)
            out.append((i.mnemonic, 'X' if re.fullmatch(r'0x[0-9a-f]+', args) else args))
    return out


def differing(code, fields, target):
    masked = {f + k for f, *_ in fields for k in range(4)}
    return [i for i in range(len(code)) if i not in masked and code[i] != target[i]]


def frame(f):
    f = dict(f, cfa=f['cfa'][:program_end(f['cfa'])])
    return json.loads(json.dumps({k: f[k] for k in FIELDS}, default=lambda b: b.hex()))


def judge(image, case, code):
    start, end = case['start'], case['end']
    require(image.fdes[start]['end'] == end, 'FDE extent')
    target = image.body(start, end - start)
    require(len(code) == len(target) and sha256(code).hexdigest() == case['body_sha256'], 'stored body')
    a, b = rows(target), rows(code)
    same = sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    bad, have = differing(code, case['fields'], target), frame(image.frame(start))
    return dict(start=hex(start), bytes=len(target), fields=len(case['fields']), differing=len(bad), first=bad[0] if bad else None,
                last=bad[-1] if bad else None, offsets=bad, instructions=[len(a), len(b)], instructions_out_of_place=[len(a) - same, len(b) - same],
                unwind_fields_that_differ=[k for k in FIELDS if have[k] != case['frame'][k]])


def extract(image, key, folder):
    start, end, pattern = FUNCTIONS[key]
    target, hits = image.body(start, end - start), []
    for path in sorted(Path(folder).glob('*.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        o = Object(data)
        for names, sec, at, size in o.functions():
            name = next((n for n in names if re.search(pattern, n)), None)
            if name and size == end - start:
                code = o.section(sec)[at:at + size]
                fields = []
                for x, (kind, index, add) in sorted(o.relocations(sec).items()):
                    if at <= x < at + size:
                        symbol = o.syms[index]
                        fields.append([x - at, kind, add, re.sub(r'(17h[0-9a-f]{16}E|Cs[0-9A-Za-z]+_|\.llvm\.\d+)', '', o.text(symbol[0])) if symbol[0] else o.section_name(symbol[2]).split('.L')[0]])
                hits.append((len(differing(code, fields, target)), name, code, fields, frame(o.frame(sec, at))))
    require(bool(hits), f'{key}: no body of {end - start} bytes')
    _, name, code, fields, f = min(hits, key=lambda h: h[:2])
    return dict(key=key, start=start, end=end, symbol=re.sub(r'(17h[0-9a-f]{16}E|Cs[0-9A-Za-z]+_)', '', name), fields=fields, frame=f,
                body_sha256=sha256(code).hexdigest()), code


def stored():
    data, at = (HERE / 'bodies.bin').read_bytes(), 0
    cases = json.loads((HERE / 'cases.json').read_text())
    require([c.get('key') for c in cases] == list(FUNCTIONS), 'cases.json does not hold the two readers')
    for case in cases:
        start, end, _ = FUNCTIONS[case['key']]
        require((case['start'], case['end']) == (start, end), f"{case['key']}: another extent")
        size = end - start
        yield case, data[at:at + size]
        at += size
    require(at == len(data), 'bodies.bin holds bytes no case accounts for')


def main():
    image = load_target()
    require(sha256(image.data).hexdigest() == SHA, 'target digest')
    built = [extract(image, *a.split('=', 1)) for a in sys.argv[1:] if '=' in a]
    if '--write' in sys.argv:
        (HERE / 'cases.json').write_text(json.dumps([c for c, _ in built], indent=1) + '\n')
        (HERE / 'bodies.bin').write_bytes(b''.join(b for _, b in built))
    cases = list(stored())
    for c, b in built:
        require((c, b) in [(json.loads(json.dumps(x)), y) for x, y in cases], f"{c['key']}: the fresh body differs from the stored one")
        print(f"{c['key']}: the fresh build gives the stored body, fields and unwind record")
    results = [judge(image, c, b) for c, b in cases]
    text = json.dumps(results, indent=1) + '\n'
    if '--write' in sys.argv:
        (HERE / 'results.json').write_text(text)
    require((HERE / 'results.json').read_text() == text, 'results.json')
    for r in results:
        require(r['differing'] > 0, 'an open body is equal now: make it a match')
        print(f"{r['start']}: {r['bytes']} bytes, same size; NOT a match: {r['differing']} bytes outside {r['fields']} relocation fields differ (+{r['first']} to "
              f"+{r['last']}); {r['instructions_out_of_place'][0]} of {r['instructions'][0]} instructions stand elsewhere; unwind fields that differ: "
              f"{', '.join(r['unwind_fields_that_differ']) or 'none'}")
    count = 0
    for (c, b), r in zip(cases, results):  # any other changed byte must change the result
        masked = {f + k for f, *_ in c['fields'] for k in range(4)}
        target = image.body(c['start'], len(b))
        for i in range(len(b)):
            if i not in masked and i not in r['offsets']:
                bad = b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
                require(differing(bad, c['fields'], target) == sorted(r['offsets'] + [i]), f'changed byte {i}')
                count += 1
        try:
            judge(image, c, b[:-1])
        except ValueError:
            count += 1
        else:
            raise SystemExit('a short body was accepted')
    print('controls refused', count)


if __name__ == '__main__':
    main()
