"""RE-009 #3923 static comparison from repository root. MIT."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-state-writer-copies'))
from record import Target, compare, functions, operands, require, sha
from dispatch import imports
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = HERE.relative_to(Path.cwd()) / 'dprobe.rs'
# Caller, scan, ring retain_mut, predicate, tree ExtractIf::next, get_quorum.
PATHS = [(0x5afa030, 0x4de0540, 0x57f1690, 0x57d44d0, 0x51520f0, 0x5377df0),
         (0x5afa1f0, 0x4de1d80, 0x57f14a0, 0x57d3eb0, 0x51515f0, 0x53779c0)]
TOKENS = {
    2: ['dprobe6retain17h', 'dprobe7release', 'dprobe7release', 'memmove',
        'drop_in_place$LT$alloc..vec..Vec$LT$dprobe..Row', '_Unwind_Resume', 'panic_in_cleanup'],
    16: ['retain_mut', 'SpecFromIter', 'dying_next', 'ExtractIf', 'SpecFromIter',
         'dying_next', '_Unwind_Resume'],
}


def build(units, change=None):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        src = SOURCE
        if change:
            old, new = change
            text = src.read_text(encoding="utf-8")
            require(text.count(old) == 1, old)
            src = Path(tmp) / src.name
            src.write_text(text.replace(old, new).replace('../RE-009-node115-part',
                           str(HERE.parent / 'RE-009-node115-part')), encoding="utf-8")
        cmd = ['rustc', '+1.95.0', '--edition=2024', '--target', 'x86_64-unknown-linux-gnu',
               '-O', '-Coverflow-checks=yes', '-Ccodegen-units='+str(units),
               '-Cllvm-args=-import-instr-limit=100', '--emit=obj', '--out-dir', tmp, str(src)]
        print('+', ' '.join(cmd).replace(tmp, 'work/<temp>'), flush=True)
        subprocess.run(cmd, check=True)
        paths = sorted(Path(tmp).glob('dprobe.dprobe.*.rcgu.o'))
        token = 'drain' if units == 2 else 'dprobe6retain17h'
        (name, code, fields), = functions(paths, token)
        for p in paths:
            obj = unwind.Object(p.read_bytes())
            for names, sec, off, size in obj.functions():
                if name in names:
                    require(len(code) == size, 'STT_FUNC extent')
                    return name, code, fields, obj.frame(sec, off)
        raise ValueError(token)


def destinations(t, a, b=None):
    if b is None:
        b = t.body(a)
    refs = operands(t.disassemble(a, b), a, a+len(b))
    return {k: v[1] for k, v in refs.items()}


def links(t):
    require(imports(t)[0x63f0a50] == '_Unwind_Resume', 'resume PLT')
    require(t.relative[0x64df4c0] == 0x1680cab, 'panic_in_cleanup')
    with open('artifacts/node/115/hl-node', 'rb') as fp:
        elf = ELFFile(fp)
        rela = elf.get_section_by_name('.rela.dyn')
        syms = elf.get_section(rela['sh_link'])
        r, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64df568]
        require(r['r_info_type'] == 6 and syms.get_symbol(r['r_info_sym']).name == 'memmove',
                'memmove GLOB_DAT')
    checks = []
    for i, (drain, scan, ring, pred, tree, quorum) in enumerate(PATHS):
        for a, site in [
                (0x5486720, 0x5488e0c if i == 0 else 0x5488dd2),
                (0x54897e0, 0x548bf4b if i == 0 else 0x548bf13)]:
            require(destinations(t, a)[site+1-a] == drain, 'finalizer')
            checks.append([hex(a), hex(site), hex(drain)])
        for a, offsets, dest in [(ring, [0x68, 0xfd], pred), (pred, [0x1c9], quorum),
                                 (tree, [0x4cc], quorum), (0x5b10e60, [0x2e, 0x7e], 0x5b0d830)]:
            refs = destinations(t, a)
            for off in offsets:
                require(refs[off] == dest, (a, off, dest))
                checks.append([hex(a), hex(a+off-1), hex(dest)])
    return checks


def linked(code, rows, addresses, a):
    result = bytearray(code)
    for r, dest in zip(rows, addresses, strict=True):
        struct.pack_into('<i', result, r['offset'], dest + r['addend'] - a - r['offset'])
    return bytes(result)


def measure(t):
    image = unwind.Image(t.data)
    doc = dict(target_sha256=SHA, call_edges=links(t), records=[])
    bodies = b''
    for units in (16, 2):
        compiled = build(units)
        require(compiled == build(units), 'two builds')
        name, code, fields, frame = compiled
        rows = [r for r, _ in fields]
        for (row, symbol), token in zip(fields, TOKENS[units], strict=True):
            kind = 9 if token in ('memmove', 'panic_in_cleanup') else 4
            require(token in symbol and row['kind'] == kind and row['addend'] == -4
                    and row['width'] == 4 and code[row['offset']:row['offset']+4] == bytes(4), symbol)
        for drain, scan, ring, pred, tree, quorum in PATHS:
            if units == 16:
                a = scan
                dest = [ring, 0x5b86860, 0x51dc470, tree, 0x5b86860, 0x51dc470, 0x63f0a50]
            else:
                a = drain
                dest = [scan, 0x5b0d830, 0x5b0d830, 0x64df568, 0x5b10e60, 0x63f0a50, 0x64df4c0]
            native = t.body(a)
            require(len(native) == len(code), (a, len(code)))
            cmp = compare(code, native, rows)
            require(cmp['relocation_qualified'], cmp)
            expected = dict(zip([r['offset'] for r in rows], dest, strict=True))
            require(destinations(t, a) == expected and linked(code, rows, dest, a) == native, 'link')
            for off in expected:
                bad = bytearray(native)
                bad[off] ^= 1
                require(compare(code, bad, rows)['relocation_qualified'] and
                        destinations(t, a, bad) != expected, 'displacement control')
            bad = bytes([native[0] ^ 1]) + native[1:]
            require(not compare(code, bad, rows)['relocation_qualified'], 'opcode control')
            target = image.frame(a)
            require(frame['personality'] == 'rust_eh_personality' and
                    target['personality'] == '0x5cad7b0', 'personality')
            adjusted = dict(frame, personality=target['personality'])
            status = unwind.cause(adjusted, target)
            require(status in ('equal', 'padding') and adjusted['sites'] == target['sites'], status)
            require('lsda' in unwind.differences(dict(frame, lsda=frame['lsda'][:-1]), target),
                    'short LSDA')
            print(hex(a), len(code), 'raw', cmp['raw_equal_bytes'], 'qualified',
                  cmp['equal_non_relocation_bytes'], 'placed', len(native), 'unwind', status,
                  'opcode, 7 displacements and LSDA controls passed')
            doc['records'].append(dict(start=a, end=a+len(native), fde=t.fdes[a], symbol=name,
                target_body_sha256=sha(native), source_offset=len(bodies), source_body_sha256=sha(code),
                relocations=rows, symbols=[s for _, s in fields], destinations=list(map(hex, dest)),
                comparison=cmp, source_frame=frame, target_frame=target, unwind_status=status))
        changes = [('m.len() < 32', 'm.len() <= 32')] if units == 16 else [
            ('saturating_sub(1000)', 'saturating_sub(999)'), ('r.1.0[3]', 'r.1.0[7]')]
        for change in changes:
            _, wrong, _, _ = build(units, change)
            diff = [i for i, (x, y) in enumerate(zip(code, wrong)) if x != y]
            require(any(all(not r['offset'] <= i < r['offset']+4 for r in rows) for i in diff), change)
            print('rejected', change, 'size', len(wrong), 'first differences', diff[:8])
        bodies += code
    return bodies, doc


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'wrong target')
    print('RE-009 #3923', SHA, flush=True)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    code, doc = measure(t)
    raw = (json.dumps(doc, indent=2, default=bytes.hex) + '\n').encode()
    for filename, data in [('bodies.bin', code), ('census.json', raw)]:
        dest = HERE / filename
        if args.write:
            dest.write_bytes(data)
        require(dest.read_bytes() == data, filename)
        print(filename, sha(data))
