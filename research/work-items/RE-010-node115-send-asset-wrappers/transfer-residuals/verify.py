#!/usr/bin/env python3
"""RE-010. Preserve both failed whole-body comparisons and check their local effects."""
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKETS = ROOT / 'research/work-items'
SPEC = importlib.util.spec_from_file_location('evm', PACKETS / 'RE-010-node115-evm-handlers/verify.py')
evm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evm)
d, require = evm.d, evm.require

PROBES = {
    'spot': ('e2b_spot_send', 29, 0x2c09980, 1645, 50),
    'hip': ('e2b_hip', 82, 0x2c0cb20, 1636, 43),
}
RUST = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
CODEGEN = ['-Ccodegen-units=16', '--emit=obj']
FLAGS = {
    'spot': CODEGEN + ['-Clto=thin'],
    'hip': ['-Cno-prepopulate-passes', '-Cpasses=function(memcpyopt),thinlto-pre-link<O3>',
            *CODEGEN, '-Clinker-plugin-lto'],
}
LINK = ['-flavor', 'gnu', '-r', '--lto-O3', '--thinlto-jobs=2',
        '-mllvm', '-machine-sink-split-probability-threshold=51', '-mllvm', '-machine-sink-bfi=false']


def source(kind, folder):
    validator = PACKETS / 'RE-010-node115-validator-dispatch'
    base = PACKETS / 'RE-010-node115-account-wrappers/main.rs'
    send = PACKETS / 'RE-010-node115-send-asset-wrappers'
    main = folder / 'main.rs'
    main.write_bytes(base.read_bytes())
    (folder / 'boundary.rs').write_bytes((validator / 'boundary.rs').read_bytes())
    (folder / 'other.rs').write_bytes((evm.BASE / 'ad_val_ref/src/other.rs').read_bytes())
    for packet in (validator, send):
        subprocess.run(['patch', '-s', '--batch', '-F0', 'main.rs'], cwd=folder,
                       input=(packet / 'handlers.patch').read_bytes(), check=True)
    require(d.digest(main.read_bytes()) == 'b14faf65b9859a028624fc7199c2df7f0b627a61518faab896bd48965be15cc1',
            'SendAsset base')
    subprocess.run(['patch', '-s', '--batch', '-F0', '-p1'], cwd=folder,
                   input=(HERE / (kind + '.patch')).read_bytes(), check=True)
    return {p.name: d.digest(p.read_bytes()) for p in sorted(folder.glob('*.rs'))}


def compile_one(kind, deps):
    deps = deps.resolve()
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        t = Path(tmp)
        hashes = source(kind, t)
        subprocess.run(RUST + ['--crate-type=lib', 'boundary.rs'], cwd=t, check=True)
        cmd = RUST + FLAGS[kind] + ['-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
        for crate in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + crate + '-*.rlib')
            cmd.extend(['--extern', f'{crate}={lib}'])
        subprocess.run(cmd + ['main.rs'], cwd=t, check=True)
        objects = sorted(t.glob('main.main.*.rcgu.o'))
        require(len(objects) == 16, 'codegen units')
        if kind == 'hip':
            sysroot = subprocess.check_output(RUST[:2] + ['--print', 'sysroot'], text=True).strip()
            lld = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
            subprocess.run([lld, *LINK, *objects, '-o', 'full.o'], cwd=t, check=True)
            objects = [t / 'full.o']
        found = []
        for path in objects:
            obj = d.Object(path.read_bytes())
            for symbol, idx, pos, size in obj.functions:
                if PROBES[kind][0] + '17h' not in symbol:
                    continue
                section = '.text.' + symbol
                require(pos == 0 and obj.sections[idx]['name'] == section
                        and len(obj.data[section]) == size, 'ELF function extent')
                found.append((hashes, obj.data[section], list(obj.relocations(section))))
        result, = found
        return result


def expected(kind):
    rows = [('alias_override', 0x2a8ab70), ('4hash', 0x4717440), ('get_index_of', 0x3ed25b0),
            ('memcmp', 0x64dfb50), ('memcmp', 0x64dfb50)]
    if kind == 'hip':
        rows += [('5venue', 0x64e6a68), ('insert_key', 0x243d590)]
    else:
        rows += [('6lookup', 0x64e50f8), ('BTreeSet', 0x451e890)]
    rows += [('check1', 0x2c202b0), ('check2', 0x2c206b0)]
    if kind == 'hip':
        rows += [('sink_hip', 0x285e370)]
    else:
        rows += [('send_spot', 0x245b750), ('_rjem_malloc', 0x64df480), ('memcpy', 0x64df508)]
    rows += [('IntoIter', 0x2443a40), ('anon.', 0x6493b30), ('panic_bounds_check', 0x64df620)]
    if kind == 'spot':
        rows += [('handle_error', 0x64df498)]
    else:
        rows += [('4drop', 0x2474630), ('panic_in_cleanup', 0x64df4c0)]
    return rows + [('4drop', 0x2474630), ('_Unwind_Resume', 0x63f0a50), ('panic_in_cleanup', 0x64df4c0)]


def resolve(kind, item, image):
    hashes, body, fields = item
    name, arm, start, length, count = PROBES[kind]
    end = start + length
    require(image.exact_fde(start) == (start, end) and len(body) == length, 'FDE extent')
    pos = image.offset(start)
    target = image.blob[pos:pos+length]
    with (evm.SWITCH / 'arms.tsv').open() as stream:
        row, = [r for r in csv.DictReader(stream, delimiter='\t')
                if r['switch'] == 'central' and int(r['index']) == arm]
    caller = int(row['call_va'], 16)
    begin = image.offset(caller)
    call, = d.decode(image.blob[begin:begin+5], caller).values()
    require(d.dest(call) == start == int(row['callee_va'], 16), 'central switch call')
    slot, dest = (0x64e6a68, 0x446af70) if kind == 'hip' else (0x64e50f8, 0x46dbba0)
    require(image.relative()[slot] == dest and image.exact_fde(dest)[0] == dest, 'resolver slot')
    source_fields = evm.operands(body, 0)
    linked_fields = evm.operands(target, start)
    require(len(fields) == len(source_fields) == len(linked_fields), 'operand census')
    relocations = []
    for (off, typ, symbol, addend), (marker, addr) in zip(fields, expected(kind), strict=True):
        operand = source_fields[off][0]
        require(marker in symbol and addend == -4 and body[off:off+4] == bytes(4), 'ELF reference')
        require(typ == (41 if kind == 'hip' and operand == 9 else operand)
                and linked_fields[off] == (operand, addr), 'linked operand')
        relocations.append(dict(offset=off, kind=typ, addend=addend, width=4, symbol=symbol, linked=addr))
    stats = d.compare(body, target, relocations)
    residual = stats['non_relocation_difference_offsets']
    require(len(residual) == count and not stats['relocation_qualified'], 'preserve residuals')
    return body, target, dict(name=name, start=start, end=end, caller=caller, resolver=dest, sources=hashes,
                              source_sha256=d.digest(body), target_sha256=d.digest(target),
                              relocations=relocations, comparison=stats)


# All addresses are linked VAs. Rebase the unlinked section for local jumps only.
def block(ops, lo, hi):
    require(lo in ops and hi in ops, 'interval boundaries')
    for ins in ops.values():
        if ins.mnemonic.startswith('j'):
            require(ins.op_str.startswith('0x') and not lo < int(ins.op_str, 16) < hi,
                    'branch into changed sequence')
    return [f'{ins.mnemonic} {ins.op_str}'.strip() for pc, ins in ops.items() if lo <= pc < hi]


def effects(kind, code):
    start = PROBES[kind][2]
    ops = d.decode(code, start)
    if kind == 'spot':
        # These writes are disjoint, and none reads a register written by another.
        collector = block(ops, 0x2c09c86, 0x2c09cb7)
        header = block(ops, 0x2c09e66, 0x2c09e75)
        require(sorted(collector) == sorted([
            'lea rdi, [rsp + 0x58]', 'mov qword ptr [rsp + 0x120], 4',
            'mov qword ptr [rsp + 0x128], rdx', 'mov qword ptr [rsp + 0x100], 0',
            'mov qword ptr [rsp + 0x110], 0']), 'token selector or collector destination')
        require(sorted(header) == sorted([
            'mov qword ptr [rsp + 0x60], r14', 'mov qword ptr [rsp + 0x68], r13',
            'mov qword ptr [rsp + 0x58], rax']), 'missing-token string header')
        return dict(collector=collector, header=header)

    guard = block(ops, 0x2c0cdda, 0x2c0cde0)
    cmp, jump = guard
    require(cmp.startswith('cmp rcx, 0x') and jump in ('jb 0x2c0cde9', 'jbe 0x2c0cde9'),
            'unsigned length comparison')
    bound = int(cmp.split(', ')[1], 16) + int(jump.startswith('jbe '))
    require(bound == 101, 'first rejected byte length')
    require(block(ops, 0x2c0cde0, 0x2c0cde9) == ['mov ax, 0x158', 'jmp 0x2c0cf75'],
            'error edge')
    # Each list describes an indivisible load/store pair or a single store.
    # Both schedules must consume the incoming AX before overwriting EAX.
    writes = block(ops, 0x2c0cfca, 0x2c0cff4)
    tag = ['mov word ptr [r15 + 0x10], ax']
    payload = ['mov qword ptr [r15 + 0x18], rbx',
               'movdqa xmm0, xmmword ptr [rsp + 0x150]', 'movdqu xmmword ptr [r15 + 0x20], xmm0']

    def low(reg):
        return [f'mov {reg}, dword ptr [rsp + 8]', f'mov dword ptr [r15 + 0x12], {reg}']

    def high(reg):
        return [f'movzx e{reg}, word ptr [rsp + 0xc]', f'mov word ptr [r15 + 0x16], {reg}']

    require(writes in (high('cx') + low('ecx') + payload + tag,
                       tag + low('eax') + high('ax') + payload), 'returned error layout')
    require(block(ops, 0x2c0cff4, 0x2c0cff8) + block(ops, 0x2c0cff8, 0x2c0d00a) == [
        'mov byte ptr [r15], 0xf', 'add rsp, 0x168', 'pop rbx', 'pop r12', 'pop r13',
        'pop r14', 'pop r15', 'pop rbp', 'ret'], 'return without another scratch read')
    return dict(guard=guard, first_rejected=bound, error=writes)


def controls(kind, body, target, row):
    if kind == 'hip':
        spans = [(0x2c0cdda, 0x2c0cde0), (0x2c0cfca, 0x2c0cff4)]
        # Change immediate, condition, local destination, source and output offsets.
        corrupt = [0x2c0cddd, 0x2c0cdde, 0x2c0cddf, 0x2c0cfce, 0x2c0cfd3, 0x2c0cff3]
    else:
        spans = [(0x2c09c86, 0x2c09cb7), (0x2c09e66, 0x2c09e75)]
        corrupt = [0x2c09c8a, 0x2c09c93, 0x2c09c9b, 0x2c09e6a, 0x2c09e6f, 0x2c09e74]
    offsets = {addr - row['start'] for lo, hi in spans for addr in range(lo, hi)}
    residual = set(row['comparison']['non_relocation_difference_offsets'])
    require(residual <= offsets, 'difference outside the explained instructions')
    for field in row['relocations']:
        at = field['offset']
        require(not offsets.intersection(range(at, at + 4)), 'relocation in changed instructions')
    row['target_order'] = effects(kind, target)
    row['rust_order'] = effects(kind, body)
    require(row['target_order'] != row['rust_order'], 'lost negative result')
    for addr in corrupt:
        mutant = bytearray(target)
        mutant[addr - row['start']] ^= 1
        try:
            effects(kind, bytes(mutant))
        except ValueError:
            continue
        raise ValueError(f'undetected change at {addr:#x}')
    row['rejected_mutations'] = corrupt


def main(args):
    image = d.read_target(d.NODE.read_bytes())
    dirs = [args.build_root.resolve() / f'probe-{i}' for i in (1, 2)]
    require(dirs[0].resolve() != dirs[1].resolve(), 'isolated builds')
    for directory in dirs:
        if not (directory / 'release/deps').is_dir():
            env = dict(os.environ, CARGO_TARGET_DIR=str(directory))
            env.setdefault('CARGO_BUILD_JOBS', '2')
            subprocess.run(evm.CARGO, env=env, cwd=evm.BASE, check=True)
    results = dict(target_sha256=d.SHA, rust=RUST, flags=FLAGS, hip_link=LINK,
                   capstone=d.capstone.__version__, builds=[])
    raw = bytearray()
    for kind in PROBES:
        first, second = [compile_one(kind, directory / 'release/deps') for directory in dirs]
        require(first == second, 'independent rebuilds')
        body, target, row = resolve(kind, first, image)
        controls(kind, body, target, row)
        row['offset'] = len(raw)
        raw.extend(body)
        results['builds'].append(row)
        stats = row['comparison']
        print(f"{kind} {row['start']:#x}..{row['end']:#x} raw={stats['raw_equal_bytes']}/{len(body)} "
              f"fields={len(row['relocations'])} residual={len(stats['non_relocation_difference_offsets'])} "
              f"controls={len(row['rejected_mutations'])} qualified={stats['relocation_qualified']}")
    for name, content in [('records.json', json.dumps(results, indent=2, sort_keys=True)), ('rebuilt.hex', raw.hex())]:
        path = HERE / name
        if args.write:
            path.write_text(content + '\n')
        require(path.read_text() == content + '\n', 'changed comparison ' + name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build-root', type=Path, default=ROOT / 'work' / HERE.name)
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args())
