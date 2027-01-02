#!/usr/bin/env python3
"""RE-001: tracker add for VoteGlobalAction, #115 0x5378220. Not matched: extents differ, no byte is credited.

  check.py                verify the committed body, comparison and #115 observations
  check.py --build DIR    build harness/ into the fresh directory DIR, write body.bin and records.json
  check.py --rebuild DIR  build again into DIR and require the committed body and comparison
  check.py --variants DIR build the variants below in DIR and print one line for each
The captured node is parsed, never run.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Object reader, #115 reader and relocation-aware comparison of the matched sibling packet; metric of the first packet.
hsa = load('hash_signature_add_check', ITEMS / 'RE-001-i3914-hash-signature-add-537b870/check.py')
old = load('vote_tracker_add_verify', ITEMS / 'RE-010-node115-vote-tracker-add-5378220/verify.py')
START, END = 0x5378220, 0x537aa59
CONTROLS = (0x368acd0, 0x368d380, 0x368e2e0, 0x537b870)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

KNOWN = '''        let known = match signer {
            Signer::First(a) => qa.has(a),
            Signer::Second(b) => qb.has(b),
        };
'''
UNITS = ('Cargo.toml', 'codegen-units = 6\n', '')
VARIANTS = {
    'harness': [],
    'default units': [UNITS],
    '1 unit': [('Cargo.toml', 'codegen-units = 6', 'codegen-units = 1')],
    '12 units': [('Cargo.toml', 'codegen-units = 6', 'codegen-units = 12')],
    '16 units': [('Cargo.toml', 'codegen-units = 6', 'codegen-units = 16')],
    'edition 2024': [('Cargo.toml', 'edition = "2021"', 'edition = "2024"')],
    'only the digest returned': [
        ('src/main.rs', '''    qb: &BTreeSet<Address>,
) -> Option<Agreed<Digest, Address, (), VoteGlobalAction>> {''', '''    qb: &BTreeSet<Address>,
) -> Option<VoteGlobalAction> {'''),
        ('src/main.rs', 't.add((), d, s, &(), qa, qb)', 't.add((), d, s, &(), qa, qb).map(|a| a.digest)')],
    'digest cloned for the result': [('src/main.rs', 'votes.agreed(d);', 'votes.agreed(d.clone());')],
    'signer cloned for the known test': [('src/main.rs', 'match signer {\n            Signer::First(a) => qa',
                                          'match signer.clone() {\n            Signer::First(a) => qa')],
    'known test by reference': [('src/main.rs', KNOWN, KNOWN.replace('match signer', 'match &signer').replace(
        'has(a)', 'has(a.clone())').replace('has(b)', 'has(b.clone())'))],
}


def disasm(code):
    return [(i.address, i.mnemonic, i.op_str) for i in MD.disasm(code, 0)]


def fields_masked(code):
    out = []
    for _, m, o in disasm(code):
        o = re.sub(r'\[rip [+-] (0x[0-9a-f]+|\d+)\]', '[rip]', o)
        out.append(m + ' ' + (re.sub(r'^0x[0-9a-f]+$', 'T', o) if m[0] == 'j' or m == 'call' else o))
    return out


def compile_harness(source, directory):
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=hsa.FLAGS, CARGO_INCREMENTAL='0')
    env.setdefault('CARGO_BUILD_JOBS', '4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q', '--manifest-path',
                    str(source / 'Cargo.toml')], check=True, env=env, stderr=subprocess.PIPE, text=True)
    return hsa.functions(directory / 'release/deps')


def vote(defined):
    """The compiled add: a5378220, or the Tracker::add instance when a5378220 only forwards to it."""
    names = [n for n in defined if n == 'a5378220' or re.search(r'7Tracker.*3addB', n)]
    found = [(n, defined[n][0].body(defined[n][1])[0]) for n in names]
    found = [(n, b) for n, b in found if len(b) > 6000]
    if not (len(found) == 1):
        raise AssertionError([(n, len(b)) for n, b in found])
    return found[0]


def controls(target, defined):
    """Sibling instances matched by other packets: does this source still give them?"""
    good = []
    for start in CONTROLS:
        f, sym = defined['a%x' % start]
        body, rows = f.body(sym)
        size = target.ends[start] - start
        if len(body) == size and hsa.compare(body, target.at(start, size), hsa.fields(f, rows, sym['st_value']))[
                'relocation_qualified']:
            good.append('%#x' % start)
    return good


def ratio(a, b):
    import difflib
    return round(difflib.SequenceMatcher(None, a, b, autojunk=False).ratio(), 4)


def comparison(want, code):
    a, b = old.masked(want), old.masked(code)
    regs = lambda x: re.sub(r'0x[0-9a-f]+', 'X', re.sub(
        r'\b(r[a-z0-9]+|e[a-z]{2}|[a-d][lh]|[sd]il|[sb]pl|xmm\d+)\b', 'R', x))
    return {'mode': 'extent-mismatch', 'target_bytes': len(want), 'source_bytes': len(code),
            'target_instructions': len(a), 'source_instructions': len(b), 'masked_ratio': ratio(a, b),
            'mnemonic_ratio': ratio([x.split()[0] for x in a], [x.split()[0] for x in b]),
            'register_masked_ratio': ratio([regs(x) for x in a], [regs(x) for x in b])}


def shape(code):
    """Frame size, and in address order the constant length (edx) set before each call within six instructions."""
    ins = disasm(code)
    frame = next(o.split(', ')[1] for _, m, o in ins if m == 'sub' and o.startswith('rsp, '))
    copies = []
    for k, (_, m, o) in enumerate(ins):
        if m == 'call':
            for _, m2, o2 in reversed(ins[max(0, k - 6):k]):
                if m2 == 'call':
                    break
                if m2 == 'mov' and re.fullmatch(r'edx, 0x[0-9a-f]+', o2):
                    copies.append(o2.split(', ')[1])
                    break
    return {'frame': frame, 'copies': ','.join(copies)}


def observations(target):
    """Facts of the README, read from #115."""
    code = target.at(START, END - START)
    ins = {START + a: (m, o) for a, m, o in disasm(code)}
    order = sorted(ins)

    def before(va, n):
        k = order.index(va)
        return [' '.join(ins[a]) for a in order[k - n:k]]
    names = {}
    for a in order:     # imports reached through the GOT: called or loaded into a register
        slot = re.search(r'\[rip \+ (0x[0-9a-f]+)\]', ins[a][1])
        if slot and ins[a][0] in ('call', 'mov'):
            k = order.index(a)
            following = order[k + 1] if k + 1 < len(order) else END
            names[a] = target.dyn.get(following + int(slot[1], 16))
    # Where the first argument (the result pointer) is saved, before the first call.
    saved = next(' '.join(ins[a]) for a in order if ins[a][0] == 'mov' and ins[a][1].endswith('], rdi'))
    out = {'result_pointer_saved': saved}
    for name, va in (('result', 0x537a97b), ('digest_move', 0x5378b90)):
        if not (ins[va][0] == 'call'):
            raise AssertionError(hex(va))
        source = names.get(va)
        if source is None:      # call through a register: the last import loaded into it
            source = names[max(a for a in names if a < va and ins[a][1].startswith(ins[va][1] + ','))]
        out[name] = {'at': '%#x' % va, 'calls': source, 'before': before(va, 4)}
    return out


def main():
    target = hsa.Target()
    if not (target.ends[START] == END):
        raise AssertionError('extent is not a complete FDE')
    want = target.at(START, END - START)
    mode, directory = (sys.argv[1], Path(sys.argv[2])) if len(sys.argv) == 3 else (None, None)
    if mode == '--variants':
        for k, (name, edits) in enumerate(VARIANTS.items()):
            src = directory / ('src%d' % k)
            shutil.copytree(HERE / 'harness', src)
            for file, a, b in edits:
                text = (src / file).read_text()
                if not (text.count(a) == 1):
                    raise AssertionError((name, a, text.count(a)))
                (src / file).write_text(text.replace(a, b))
            if name == 'edition 2024':
                for file in src.rglob('*.rs'):
                    text = file.read_text().replace('#[no_mangle]', '#[unsafe(no_mangle)]')
                    file.write_text(re.sub(r'(?m)^(\s*)extern "C" \{', r'\1unsafe extern "C" {', text))
            defined = compile_harness(src, directory / ('out%d' % k))
            good = len(controls(target, defined))
            try:
                _, code = vote(defined)
            except AssertionError as error:
                print(f'{name}: no single add body over 6,000 B {error}, controls equal {good}/4', flush=True)
                shutil.rmtree(directory / ('out%d' % k))
                continue
            c, s = comparison(want, code), shape(code)
            print(f"{name}: {len(code)} B, masked {c['masked_ratio']} mnemonic {c['mnemonic_ratio']} register-masked "
                  f"{c['register_masked_ratio']}, frame {s['frame']}, controls equal {good}/4", flush=True)
            shutil.rmtree(directory / ('out%d' % k))
        return
    if mode:
        defined = compile_harness(HERE / 'harness', directory)
        good = controls(target, defined)
        if not (len(good) == 4):
            raise AssertionError(('sibling instances', good))
        print('controls from the same source, equal outside relocation fields:', *good)
        name, code = vote(defined)
        if mode == '--build':
            (HERE / 'body.bin').write_bytes(code)
            record = {'id': 'node115-l1-shared-vote-tracker-add-5378220', 'start': START, 'end': END, 'symbol': name,
                      'target_body_sha256': hsa.sha(want), 'source_offset': 0, 'source_length': len(code),
                      'source_body_sha256': hsa.sha(code), 'comparison': comparison(want, code),
                      'shape': {'target': shape(want), 'source': shape(code)}}
            doc = {'schema_version': 1, 'packet': HERE.name, 'rustc': '1.95.0',
                   'target': {'path': 'artifacts/node/115/hl-node', 'sha256': hsa.NODE_SHA},
                   'records': [record], 'observations': observations(target)}
            (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')
        else:
            if not ((HERE / 'body.bin').read_bytes() == code):
                raise AssertionError('rebuild differs')
    doc = json.loads((HERE / 'records.json').read_text())
    record, code = doc['records'][0], (HERE / 'body.bin').read_bytes()
    if not (record['target_body_sha256'] == hsa.sha(want) and record['source_body_sha256'] == hsa.sha(code)):
        raise AssertionError()
    if not (record['comparison'] == comparison(want, code)):
        raise AssertionError('comparison differs')
    if not (record['shape'] == {'target': shape(want), 'source': shape(code)}):
        raise AssertionError('shape differs')
    if not (doc['observations'] == observations(target)):
        raise AssertionError('observations differ')
    for k, v in {**record['comparison'], **record['shape'], **doc['observations']}.items():
        print(k, v)
    print('extent-mismatch: %d against %d B, no byte credited' % (len(code), len(want)))


if __name__ == '__main__':
    main()
