#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-009 / #3923. Compare one split and follow both apply callers through it."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
if not __debug__:
    raise SystemExit('Run without -O')
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3923-step2-a'
PREV = HERE.parent / 'RE-009-i3923-abci-rebuild-mixed-split'
ALLOC = HERE.parent / 'RE-009-node115-abci-history-split-off/probe/alloc.rs'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind
import ring

# Reuse the earlier MIT symbol, constant, GOT and PLT binding checks.
spec = importlib.util.spec_from_file_location('mixed', PREV / 'replay.py')
mixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mixed)
elf, START = mixed.elf, mixed.START
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '81c2cd1ca70fb5a73e6bc1c83bfb6599384b1445'
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
         '-Copt-level=3', '-Coverflow-checks=yes', '-Cllvm-args=-threads=1']
PATH = str(HERE.relative_to(ROOT))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(*args):
    print(' '.join(str(x).replace(str(ROOT)+'/', '') for x in args), flush=True)
    subprocess.run(args, check=True, cwd=ROOT)


def build(out):
    folder = out / 'split'
    folder.mkdir(parents=True)
    driver = out / 'collect.sh'
    shutil.copyfile(HERE / 'collect.sh', driver)
    driver.chmod(0o700)
    lib = out / 'libring.rlib'
    run(*FLAGS, '--crate-type=rlib', '--crate-name=ring', '-Cembed-bitcode=yes',
        '-Ccodegen-units=1', HERE / 'partition.rs', '-o', lib)
    run(*FLAGS, '-Ccodegen-units=8', '-Clto=thin', '--crate-name=split',
        '--emit=obj,link', '--out-dir', folder, '--extern', f'ring={lib}',
        f'-Clinker={driver}', HERE / 'split.rs')
    units = list(elf.functions(folder, '_ZN'))
    unit, = [u for u in units if 'L1Map' in u[1] and '9split_off17h' in u[1]]
    return unit, units


def frame(folder, sym):
    image = unwind.load_target()
    target = image.frame(START)
    objects = [unwind.Object(f.read_bytes()) for f in sorted(folder.glob('*.o'))]
    (obj, index, off, size), = [(o, i, a, n) for o in objects
                              for names, i, a, n in o.functions() if sym in names]
    source = obj.frame(index, off)
    assert off == 0 and size == source['range'] == target['range'] == 1594
    assert source['sites'] == target['sites'] and source['filters'] == target['filters']
    assert source['types'] == target['types'] == ()
    status = unwind.cause(source, target)
    assert status in ('equal', 'padding')
    assert source['personality'] == 'rust_eh_personality'
    sec, pos, end, _, _ = obj._sites[index, off]
    fde = obj.section(sec)[pos:end]
    assert obj.place(obj.relocations(sec)[pos+8]) == (index, off)
    table, at = obj.place(obj.relocations(sec)[pos+17])
    assert obj.section(table)[at:at+len(target['lsda'])] == target['lsda']
    raw = image._record_bytes(target['fde'])
    extra = len(fde)-len(raw)
    assert extra in (0, 4) and fde[len(raw):] == bytes(extra)
    # Check the actual link-sensitive FDE fields independently of the decoded comparison.
    placed = bytearray(fde[:len(raw)])
    va = target['fde']
    struct.pack_into('<IIi', placed, 0, len(placed)-4, va+4-target['cie_va'], START-(va+8))
    struct.pack_into('<i', placed, 17, target['lsda_va']-(va+17))
    assert placed == raw
    for field in ('lsda', 'cie', 'cfa'):
        for k in range(len(target[field])):
            changed = {**target, field: flip(target[field], k)}
            assert unwind.cause(source, changed) not in ('equal', 'padding')
    return dict(status=status, object_fde=fde.hex(), target_fde=raw.hex(),
                object_tail_padding=extra, source=source, target=target,
                object_sha256=sha(obj.data), target_cie=image._record_bytes(target['cie_va']).hex())


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def place(code, relas):
    out = bytearray(code)
    for r in relas:
        k = r['offset']
        assert r['kind'] in (2, 4, 9) and r['addend'] == -4 and out[k:k+4] == bytes(4)
        struct.pack_into('<i', out, k, mixed.EXPECTED[k] + r['addend'] - (START+k))
    return bytes(out)


def evaluate(t, folder, unit, units):
    _, symbol, code, fields = unit
    native = t.body(START)
    assert (len(code), len(native), len(fields)) == (1594, 1594, 19)
    bindings = mixed.bindings(t, folder, unit, units)
    relas = [f for f, _, _ in fields]
    unlinked = elf.compare(code, native, relas)
    assert unlinked['relocation_qualified'] and not unlinked['raw_equal']
    placed = place(code, relas)
    assert placed == native
    instructions = t.disassemble(START, placed)
    assert len(instructions) == 356
    edges = elf.operands(instructions, START, START+len(code))
    assert {k: va for k, (_, va) in edges.items()} == mixed.EXPECTED
    for r, (_, ref, _) in zip(bindings, fields, strict=True):
        k = r['offset']
        insn, va = edges[k]
        assert va == int(r['target'], 16)
        r.update(instruction_va=hex(insn.address), placed_instruction=insn.bytes.hex(),
                 displacement=struct.unpack_from('<i', placed, k)[0],
                 compiler_symbol=ref)
        if va in mixed.CODE:
            r['target_helper_sha256'] = sha(t.body(va))
            r['source_helper_sha256'] = [sha(u[2]) for u in units if u[1] == ref.removeprefix('.text.')]
    return code, placed, dict(symbol=symbol, relocations=relas, bindings=bindings,
                              source_sha256=sha(code), target_sha256=sha(native),
                              placed_sha256=sha(placed), unplaced=unlinked,
                              placed=elf.compare(placed, native, []))


def reject(code, target, relas):
    mask = {r['offset'] + j for r in relas for j in range(4)}
    for i in range(len(code)):
        corrupt = flip(target, i)
        assert elf.compare(code, corrupt, relas)['relocation_qualified'] == (i in mask)
        assert place(code, relas) != corrupt
        if i in mask:
            k, = [r['offset'] for r in relas if 0 <= i-r['offset'] < 4]
            assert START+k+4+struct.unpack_from('<i', corrupt, k)[0] != mixed.EXPECTED[k]
    for i in range(len(relas)):
        assert place(code, relas[:i]+relas[i+1:]) != target
    for cut in (code[:-1], code[1:], code+bytes(1)):
        try:
            elf.compare(cut, target, relas)
        except ValueError:
            continue
        raise AssertionError('accepted wrong extent')
    return dict(fixed=len(code)-len(mask), displacement=len(mask), omitted=len(relas), extent=3)


def previous(t, relas):
    prior = (PREV / 'compiler.bin').read_bytes()
    assert sha(prior) == '6ed41f3cf1aeba4793aa1186f90f8658e50a053d772a035e289c4867da5cb9ed'
    old = json.loads((PREV / 'comparison.json').read_text(encoding="utf-8"))
    assert old['target_sha256'] == SHA and old['native_sha256'] == sha(t.body(START))
    historic = [{k: row[k] for k in ('offset', 'width', 'kind', 'addend')}
                for row in old['bindings']]
    assert historic == relas
    metrics = elf.compare(prior, t.body(START), historic)
    assert metrics['non_relocation_difference_offsets'] == old['non_relocation_differences']
    return dict(source_sha256=sha(prior), unplaced=metrics,
                placed=elf.compare(place(prior, historic), t.body(START), []))


def callers(t):
    out = []
    for start, begin, call, *_ in ring.SITES:
        body = t.body(start)
        insns = t.disassemble(start, body)
        hits = [i.address for i in insns if i.mnemonic == 'call' and i.op_str == hex(START)]
        assert hits == [call]
        out.append(dict(fde=t.fdes[start], sha256=sha(body), site=hex(call),
                        instructions=[[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str]
                                      for i in insns if begin <= i.address <= call]))
    return out


def behavior(t, folder):
    common = [*FLAGS, '-Ccodegen-units=1', '-Adead_code', '-Aunused_imports',
              '--extern', f'ring={folder}/libring.rlib']
    exe = folder / 'observe'
    run(*common, '--cfg', 'test', HERE / 'cases.rs', '-o', exe)
    mutant = folder / 'inclusive.rs'
    src = (HERE / 'partition.rs').read_text(encoding="utf-8")
    assert src.count('k < key') == 1
    mutant.write_text(src.replace('k < key', 'k <= key'), encoding="utf-8")
    bad = folder / 'libinclusive.rlib'
    run(*FLAGS, '--crate-type=rlib', '--crate-name=ring', '-Ccodegen-units=1',
        mutant, '-o', bad)
    run(*common[:-1], f'ring={bad}', '--cfg', 'test', HERE / 'cases.rs', '-o', folder / 'wrong')
    checks = ring.compare(t, exe, folder / 'wrong')
    tests = folder / 'tests'
    run(*common, '--test', HERE / 'split.rs', '-o', tests)
    run(tests, '--test-threads=1')
    return checks


def dump(record):
    return (json.dumps(record, default=bytes.hex, indent=2, sort_keys=True)+'\n').encode()


def main():
    assert sys.argv[1:] in ([], ['--write'])
    os.sched_setaffinity(0, [min(os.sched_getaffinity(0))])
    WORK.mkdir(exist_ok=True, parents=True)
    os.environ.update(TMPDIR=str(WORK), CARGO_NET_OFFLINE='true', RAYON_NUM_THREADS='1')
    tools = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in tools
    print(tools, 'node #115', SHA)
    t = elf.Target()
    assert sha(t.data) == SHA
    with tempfile.TemporaryDirectory(dir=WORK, prefix='replay-') as temp:
        first, second = Path(temp) / 'one', Path(temp) / 'two'
        a, b = build(first), build(second)
        assert a[0][1:] == b[0][1:]
        code, placed, row = evaluate(t, first, *a)
        assert evaluate(t, second, *b) == (code, placed, row)
        frames = frame(first / 'split', row['symbol'])
        assert frame(second / 'split', row['symbol']) == frames
        prior = previous(t, row['relocations'])
        controls = reject(code, placed, row['relocations'])
        print('prior placed differences', prior['placed']['raw_difference_offsets'])
        print('two serial builds, raw', row['unplaced']['raw_equal_bytes'], 'fixed',
              row['unplaced']['equal_non_relocation_bytes'], 'placed',
              row['placed']['raw_equal_bytes'], 'of', len(code), 'unwind', frames['status'])
        print('corruptions rejected', controls)
        cases = behavior(t, first)
        print('caller comparisons', cases['totals'])
    report = dict(base=BASE, node_sha256=SHA, fde=t.fdes[START], compiler=tools, flags=FLAGS,
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
                          [HERE/'split.rs', HERE/'partition.rs', HERE/'cases.rs', HERE/'collect.sh',
                           ALLOC, PREV/'cases.rs', PREV/'replay.py', PREV/'comparison.json']},
                  callers=callers(t), history=prior, comparison=row, unwind=frames,
                  controls=controls, ring=cases)
    candidate = dict(id='node115-foundation-history-split-4de4a60', target='node115',
                     component='foundation', label='L1Map::split_off over 40-byte history rows, inlined ring search',
                     start=START, end=START+len(code), target_body_sha256=sha(placed),
                     source_kind='first-party clean-room rebuild',
                     boundary_basis='Complete #115 .text FDE and rustc 1.95.0 ThinLTO STT_FUNC with FDE',
                     source=dict(path=PATH+'/compiler.bin', encoding='binary', offset=0,
                                 length=len(code), body_sha256=sha(code)),
                     evidence=PATH+'/records.json',
                     relocations=dict(path=PATH+'/records.json', pointer=['comparison', 'relocations']))
    for name, data in [('compiler.bin', code), ('placed.bin', placed),
                       ('records.json', dump(report)),
                       ('candidate.json', dump(dict(schema_version=1, windows=[candidate])))]:
        if sys.argv[1:]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(name, sha(data))
    print('PASS one complete candidate, no registration')


if __name__ == '__main__':
    main()
