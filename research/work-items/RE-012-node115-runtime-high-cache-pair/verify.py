"""Static comparison of the client-cache pair cleanup; never execute captured ELFs."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT/'research/work-items/RE-012-node115-runtime-high-nv-reject/verify.py'
spec = importlib.util.spec_from_file_location('nv_cleanup', HELPER)
nv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nv)
w = nv.w
require, sha = w.require, w.sha
START, SIZE = 0x5a51340, 97
SITES = {21: 'body', 51: 'rows', 85: 'rows', 93: w.RESUME}


def build(directory, swapped=False):
    directory = directory.resolve()
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--bin', 'cache-pair']
    if swapped:
        cmd += ['--features', 'swapped']
    cmd += ['--', '-Clink-arg=-Wl,--emit-relocs']
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=HERE/'model',
                   env=dict(os.environ, CARGO_HOME=str(directory/'empty'), CARGO_TARGET_DIR=str(directory)))
    return w.Image((directory/'release/cache-pair').read_bytes())


def frame(image, start):
    f, = image.frames[start]
    require(f['end'] == start + SIZE, 'FDE extent')
    header = image.read('.eh_frame', f['fde'], 17)
    length = 4 + int.from_bytes(header[:4], 'little')
    raw = image.read('.eh_frame', f['fde'], length)
    cfi = raw[17+header[16]:]
    lsda = image.read('.gcc_except_table', f['lsda'], 12)
    require(lsda == bytes.fromhex('ffff010810093f0019480000'), 'pair cleanup LSDA')
    return dict(f, cfi=cfi.hex(), lsda_bytes=lsda.hex())


def inputs(image):
    table = image.elf.get_section_by_name('.symtab')
    symbol, = (s for s in table.iter_symbols()
               if 'drop_in_place$LT$cache_pair..CachePair$GT$' in s.name)
    all_symbols = list(table.iter_symbols())
    syms = {}
    for role, name in [('parent', 'cache_pair..payload..Parent$GT$'),
                       ('certified', 'cache_pair..payload..Certified$GT$'),
                       (w.FREE, w.FREE), (w.PANIC, '4core9panicking16panic_in_cleanup')]:
        syms[role], = (s for s in all_symbols if name in s.name)
    for role in ('body', 'rows', 'bytes'):
        syms[role], = (s for s in all_symbols if 'Arc$LT$T$C$A$GT$9drop_slow' in s.name
                       and s['st_size'] == nv.SIZE[role])
    addresses = {role: s['st_value'] for role, s in syms.items()}
    va = symbol['st_value']
    require(symbol['st_size'] == SIZE, 'pair symbol size')
    fields = {}
    for r in image.elf.get_section_by_name('.rela.text').iter_relocations():
        off = r['r_offset']-va
        if 0 <= off < SIZE:
            require(off not in fields, 'duplicate relocation')
            fields[off] = (r['r_info_type'], r['r_addend'], table.get_symbol(r['r_info_sym']).name)
    return symbol, syms, addresses, fields


def validate(source, captured, image, target, va, syms, addresses, fields):
    require(len(source) == len(captured) == SIZE, 'extent')
    require(list(fields) == list(SITES), 'relocation coverage')
    rows = []
    for off, role in SITES.items():
        kind, addend, name = fields[off]
        expected_name = w.RESUME if role == w.RESUME else syms[role].name
        require(kind == (4 if role == w.RESUME else 9) and addend == -4, 'kind/addend')
        require(name == expected_name, 'relocation symbol')
        a = nv.edge(image, source, va, off, role, addresses)
        b = nv.edge(target, captured, START, off, role, nv.VA)
        rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, role=role,
                         source_operand=a, target_operand=b,
                         source_destination=addresses.get(role, a), target_destination=nv.VA.get(role, b)))
    result = w.compare(source, captured, rows)
    require(result['relocation_qualified'], 'non-relocation diff')
    return rows, result


def collect(image, target, controls=True):
    symbol, syms, addresses, fields = inputs(image)
    va = symbol['st_value']
    source = image.read('.text', va, SIZE)
    captured = target.read('.text', START, SIZE)
    def check(a, b, f=fields):
        return validate(a, b, image, target, va, syms, addresses, f)
    rows, comparison = check(source, captured)
    if controls:
        for i in range(SIZE):
            for left in (True, False):
                changed = bytearray(source if left else captured)
                changed[i] ^= 1
                try:
                    check(changed if left else source, captured if left else changed)
                except ValueError:
                    continue
                raise AssertionError(('accepted mutation', i, left))
        for off, (kind, addend, name) in fields.items():
            try:
                check(source, captured, {**fields, off: (2, addend, name)})
            except ValueError:
                continue
            raise AssertionError(('accepted kind', off))
    sf, tf = frame(image, va), frame(target, START)
    require(sf['cfi'] == tf['cfi'], 'CFI difference')
    relocs = list(image.elf.get_section_by_name('.rela.text').iter_relocations())
    witnesses = []
    for role in ('body', 'rows', 'bytes'):
        raw, witness = nv.record(image, target, role, syms, relocs)
        witnesses.append(dict(witness, source_hex=raw.hex()))
    row = dict(start=START, end=START+SIZE, symbol=symbol.name, source_offset=0,
               source_body_sha256=sha(source), target_body_sha256=sha(captured),
               source_frame=sf, target_frame=tf, relocations=rows, **comparison)
    return source, dict(records=[row], summary=w.summarize([row]), uncredited_callees=witnesses)


def caller(target):
    start, size, offset = 0x5a5d5a0, 944, 0x393
    f, = target.frames[start]
    require(f['end'] == start+size, 'cache caller FDE')
    raw = target.read('.text', start, size)
    require(raw[offset] == 0xe8 and w.dest(raw, start, offset+1) == START, 'cache cleanup call')
    # The pair is saved at entry, and the same two words reach the landing-pad call.
    require(raw[23:33] == bytes.fromhex('48897424484889542450'), 'saved pair')
    require(raw[offset-5:offset] == bytes.fromhex('488d7c2448'), 'landing-pad pair address')
    return dict(f, body_sha256=sha(raw), call=start+offset, cleanup=START,
                saved_pair_offset=0x48)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--build-root', type=Path)
    args = parser.parse_args()
    data = w.TARGET.read_bytes()
    require(sha(data) == w.SHA, 'wrong #115 digest')
    print(HERE.name, w.SHA, flush=True)
    target = w.Image(data)
    proof = caller(target)
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = args.build_root or Path(tmp)
        first = build(out/'one')
        source, doc = collect(first, target)
        second = build(out/'two')
        require(first.data == second.data, 'two-build ELF mismatch')
        require((source, doc) == collect(second, target), 'two-build comparison mismatch')
        control = build(out/'two', swapped=True)
        sym, = (s for s in control.elf.get_section_by_name('.symtab').iter_symbols()
                if 'drop_in_place$LT$cache_pair..CachePair$GT$' in s.name)
        raw = control.read('.text', sym['st_value'], sym['st_size'])
        require(len(raw) != SIZE, 'swapped control extent')
        try:
            collect(control, target)
        except ValueError as exc:
            require(str(exc) == 'pair symbol size', 'unexpected swapped rejection')
        else:
            raise AssertionError('accepted swapped owners')
        doc.update(work_item=HERE.name, component='node-runtime', issues=[3927, 11360],
                   target_sha256=w.SHA, caller=proof,
                   linked_elf_sha256=sha(first.data),
                   compiler=subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True),
                   input_sha256={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in (
                       HELPER, nv.HELPER, HERE.parent/'RE-012-node115-runtime-high-nv-reject/model/src/lib.rs')},
                   controls=dict(byte_mutations=SIZE*2, wrong_kinds=len(SITES),
                                 swapped=dict(source_hex=raw.hex(), bytes=len(raw),
                                              rejection='pair symbol size')))
    for name, blob in [('bodies.bin', source), ('records.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
    print('Two builds agree; 194 byte flips, four wrong kinds and swapped owners rejected.')
    print(doc['summary'])


if __name__ == '__main__':
    main()
