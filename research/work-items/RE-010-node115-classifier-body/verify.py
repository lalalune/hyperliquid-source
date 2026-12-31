#!/usr/bin/env python3
"""RE-010. Compare the complete #115 classifier, its jump table and both edges."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.parent / 'RE-010-node115-dispatch-admission'
REDUCTION = HERE.parent / 'RE-010-node115-reduction-classifier'
spec = importlib.util.spec_from_file_location('admission', PREVIOUS / 'verify.py')
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require, digest = ad.require, ad.digest
START, END = 0x36c30f0, 0x36c3175
TABLE, BATCH = 0x79afb0, 0x41d5cb0
SLOTS = {0x64e7a78: START, 0x64e8e28: BATCH}
RUST = ['rustc', '+1.95.0', '--crate-type=lib', '-O', '--edition=2021', '--emit=obj',
        '-Coverflow-checks=yes', 'typed.rs']
FLAGS = ['-Cpasses=function(loop(loop-reduce),codegenprepare,early-cse)',
         '-Cllvm-args=--disable-cgp', '-Cllvm-args=--disable-lsr']


def build(flags):
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'typed.o'
        subprocess.run([*RUST, '-o', str(path), *flags], cwd=PREVIOUS, check=True)
        obj = path.read_bytes()
    (symbol, body, fields), = [(n, body, fields) for names, body, fields in ad.object_functions(obj)
                               for n in names if '8classify17h' in n]
    rel = ad.symbols(obj, symbol)
    require([r[:3] for r in rel] == fields, 'ELF fields')
    sections = ad.sections(obj)
    named = {s['name']: ad.part(obj, s) for s in sections}
    syms = list(struct.iter_unpack('<IBBHQQ', named['.symtab']))
    require(len(named['.rodata.' + symbol]) == 92 * 4, 'table extent')
    jumps = []
    for pos, info, add in struct.iter_unpack('<QQq', named['.rela.rodata.' + symbol]):
        _, _, _, index, value, _ = syms[info >> 32]
        require(sections[index]['name'] == '.text.' + symbol and not value, 'jump section')
        require(pos == 4 * len(jumps) and info & 0xffffffff == 2, 'PC32 entry')
        jumps.append(START + add - pos)
    require(len(jumps) == 92, 'missing table entry')
    return symbol, body, rel, jumps


def audit():
    sources = ROOT / 'src/action-dispatch/src'
    inputs = {
        PREVIOUS / 'verify.py': 'cdb109da58111854a20d45a0a2f297e017296cd5d752f486beaf9f610bbfebd7',
        PREVIOUS / 'typed.rs': '2b70ca0469f2674a18caf538442585a2e0f538ef57aca21653c7f61396500bb7',
        PREVIOUS / 'records.json': '6b80ff39f394cdff655e515ba91a4fd48f1cb0097dc6e9f580d2ee5d7ee3f084',
        PREVIOUS / 'rebuilt.hex': 'd0111ac65c88224ff78784de3a31b892e6995bab4da4968777f4ec1bfa06416c',
        REDUCTION / 'records.json': 'e1ec6cc8174f7a1ff93cba383bb02be29cc953d426aa044d6dd12a1651bc4588',
        sources / 'classifier.rs': 'ba5b590444937942b46488ad7384bd6165fa3f793bd663ff906eeffb5b5f8b94',
        sources / 'dispatch.rs': 'c68155bf87ccae0402a0aa56ebfae228553ce22f545dc3be491973b58e9b5f04',
    }
    for path, sha in inputs.items():
        require(digest(path.read_bytes()) == sha, str(path))
    image = ad.load_image()
    old = json.loads((PREVIOUS / 'records.json').read_bytes())['builds']
    prior, = [r for r in old if r['name'] == 'classify']
    batch, = [r for r in old if r['name'] == 'batch_reduction_flag']
    baseline = build([])[1]
    previous = bytes.fromhex((PREVIOUS / 'rebuilt.hex').read_text())[2158:2296]
    require(len(baseline) == prior['length'] == 138 and baseline == previous and
            digest(baseline) == prior['source_body_sha256'], 'prior mismatch')
    result = build(FLAGS)
    require(result == build(FLAGS), 'repeat build')
    symbol, body, fields, jumps = result
    require(symbol == prior['symbol'] and fields == [(24, 2, -4, '.rodata.' + symbol),
            (86, 9, -4, batch['symbol'])], 'relocations')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(image.exact_fde(START) == (START, END) and len(body) == END-START, 'body')
    raw = ad.read(image, START, END-START)
    require(digest(raw) == prior['target_sha256'], 'target body')
    ops = list(md.disasm(raw, START))
    starts = {op.address for op in ops}
    require(sum(op.size for op in ops) == 133 and set(jumps) <= starts, 'decode')
    reduction = json.loads((REDUCTION / 'records.json').read_bytes())
    require(reduction['target_sha256'] == ad.SHA256 and reduction['entries'] == jumps
            and reduction['table_va'] == TABLE, 'earlier traces')
    table = ad.read(image, TABLE, 92 * 4)
    ad.switch(table, TABLE, jumps)
    call = 0x2c127af
    left, right = image.exact_fde(0x2c12690)
    caller = ad.read(image, left, right-left)
    site, = [op for op in md.disasm(caller, left) if op.address == call]
    require(site.bytes[:2] == b'\xff\x15' and ad.signed_target(call, site.bytes, 2) == 0x64e7a78,
            'MultiSig call')
    require(image.exact_fde(BATCH) == (BATCH, BATCH+91) and
            digest(ad.read(image, BATCH, 91)) == batch['target_sha256'], 'batch predicate')
    slots = [(va, info, add) for va, info, add in
             struct.iter_unpack('<QQq', ad.part(image.blob, image.named['.rela.dyn'])) if va in SLOTS]
    require(sorted(slots) == [(va, 8, dest) for va, dest in SLOTS.items()], 'relative bindings')
    rel = []
    for (off, typ, addend, name), dest in zip(fields, [TABLE, 0x64e8e28], strict=True):
        require(ad.signed_target(START, raw, off) == dest, name)
        rel.append(dict(offset=off, width=4, kind=typ, addend=addend, symbol=name,
                        destination=hex(dest), linked=hex(SLOTS[dest]) if dest in SLOTS else None))
    summary = ad.compare(body, raw, rel)
    require(summary['relocation_qualified'] and not summary['raw_equal'], 'residual')
    for pos in range(len(raw)):
        corrupted = ad.mutate(raw, pos)
        masked = any(r['offset'] <= pos < r['offset'] + 4 for r in rel)
        require(ad.compare(body, corrupted, rel)['relocation_qualified'] == masked, 'mask')
        if masked:
            require(any(ad.signed_target(START, corrupted, r['offset']) != int(r['destination'], 16)
                        for r in rel), 'operand')
    for pos in range(len(table)):
        try:
            ad.switch(ad.mutate(table, pos), TABLE, jumps)
        except ValueError:
            continue
        raise ValueError(f'accepted changed table byte {pos}')
    for va, _, add in slots:
        for pos in range(8):
            corrupted, = struct.unpack('<q', ad.mutate(struct.pack('<q', add), pos))
            require(corrupted != SLOTS[va], 'binding')
    controls = dict(body=len(raw), table=len(table), addends=8 * len(slots))
    record = dict(name='classify', symbol=symbol, start=START, end=END, length=len(body),
                  target_sha256=digest(raw), source_body_sha256=digest(body),
                  relocations=rel, comparison=summary)
    print(ad.SHA256, 'default length', len(baseline), 'repeat builds agree')
    print(f'{START:#x}..{END:#x} {len(ops)} instructions raw={summary["raw_equal_bytes"]}/133 '
          f'fields={len(rel)} residual={summary["non_relocation_difference_offsets"]}')
    print(f'{len(jumps)} destinations agree at {TABLE:#x}, {call:#x} -> {START:#x} -> {BATCH:#x}')
    print(sum(controls.values()), 'mutation controls passed')
    report = dict(sha256=ad.SHA256, builds=[record], entries=jumps, table_sha256=digest(table),
                  caller=hex(call), bindings={hex(k): hex(v) for k, v in SLOTS.items()},
                  inputs={str(k.relative_to(ROOT)): v for k, v in inputs.items()}, controls=controls,
                  default_sha256=digest(baseline), default_length=len(baseline), command=RUST,
                  extra_flags=FLAGS, capstone=capstone.__version__,
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).splitlines())
    return {'records.json': json.dumps(report, indent=2, sort_keys=True) + '\n', 'rebuilt.hex': body.hex() + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in audit().items():
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name)
