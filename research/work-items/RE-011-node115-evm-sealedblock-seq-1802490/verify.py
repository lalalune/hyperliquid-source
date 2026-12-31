#!/usr/bin/env python3
"""Compile committed Rust, compare the complete #115 FDE, and resolve its data."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import platform
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-011-alt-evm-decoders/harness'
WORK = ROOT / 'work' / HERE.name
spec = importlib.util.spec_from_file_location('evm_reader_elf', HERE.parent / 'RE-008-alt-state-decoders/census.py')
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
START, END = 0x1802490, 0x1802571
# The compared objects are Linux x86-64 ELF. On that host the commands are the recorded ones; any other host has to name the
# target, and has no linker for it. Only compiler objects are read, never the linked file.
TARGET = 'x86_64-unknown-linux-gnu'
NATIVE = (sys.platform, platform.machine()) == ('linux', 'x86_64')
CROSS_FLAGS = [] if NATIVE else ['--target', TARGET]
SHA = elf.SHA
ROLES = {
    0x641d020: (2, None), 0x641ce90: (2, None),
    0x17fbb40: (4, 'Error14invalid_length'), 0x642c538: (2, None),
    0x64dfed0: (9, '10Unexpected'), 0x2d49fb0: (2, '8Expected'),
    0x44f07a: (2, None), 0x18be120: (4, '5Error6custom'),
    0x642e2b8: (2, None), 0x64df520: (9, 'panic_const_add_overflow'),
}


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(cmd, **kwargs):
    print('+', ' '.join(map(str, cmd)), flush=True)
    subprocess.run(cmd, check=True, **kwargs)


def compile_source(variant='baseline', tests=False):
    harness = WORK / 'harness'
    if harness.exists():
        shutil.rmtree(harness)
    shutil.copytree(BASE, harness)
    path = harness / 'l/src/lib.rs'
    source = path.read_text()
    anchor = '#[derive(De)]\npub struct SealedHeaderWire'
    check(source.count(anchor) == 1, 'source anchor')
    extra = (HERE / 'header.rs').read_text()
    if variant == 'no-override':
        a = extra.index('                    #[inline(always)]\n                    fn visit_u8')
        b = extra.index('\n                    fn expecting', a)
        extra = extra[:a] + extra[b:]
    elif variant == 'wrong-expected':
        extra = extra.replace('"struct SealedHeaderWire"', '"struct SealedHeaderWore"')
    source = source.replace(anchor, 'pub struct SealedHeaderWire') + '\n' + extra
    path.write_text(source)
    registry, = (Path.home() / '.cargo/registry/src').glob('*/serde_core-1.0.229')
    flags = ['-C', 'save-temps', '-C', 'symbol-mangling-version=v0',
             '--remap-path-prefix=' + str(registry) + '=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core',
             '--remap-path-prefix=' + str(harness) + '=/reconstruction/evm-sealedblock']
    env = dict(os.environ, RUSTFLAGS=' '.join(flags), CARGO_TARGET_DIR=str(WORK / 'target'))
    build_env = dict(env, RUSTFLAGS=' '.join(flags + ([] if NATIVE else ['-Clinker=true'])))
    if not NATIVE and 'X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE' not in build_env and 'JEMALLOC_OVERRIDE' not in build_env:
        # Only saved Rust CGU objects are read; cross-compiling C jemalloc is unnecessary off Linux.
        stub = WORK / 'libjemalloc.a'
        stub.parent.mkdir(parents=True, exist_ok=True)
        stub.write_bytes(b'!<arch>\n')
        build_env['X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE'] = str(stub)
    command = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
               '--manifest-path', str(harness / 'Cargo.toml'), '--features', 'wire-only', *CROSS_FLAGS]
    # Drop the binary's saved objects before each link, so stale CGUs cannot qualify.
    deps = WORK / 'target' / ('.' if NATIVE else TARGET) / 'release/deps'
    if deps.exists():
        for p in deps.glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o'):
            p.unlink()
    run(command, env=build_env)
    if tests:
        run(['cargo', '+1.95.0', 'test', '--offline', '--locked', '--manifest-path',
             str(harness / 'l/Cargo.toml'), '--features', 'wire-only', '--lib'], env=env)
    return [elf.Obj(p) for p in sorted(deps.glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o'))]


def symbol_key(obj, symbol):
    return symbol.name or obj.sections[symbol['st_shndx']].name


def resolve(objects, obj, symbol, addend=0):
    ref = obj.referent(symbol, addend)
    if ref is not None:
        return obj, ref
    found = []
    for other in objects:
        for s in other.st.get_symbol_by_name(symbol.name) or []:
            ref = other.referent(s, addend)
            if ref is not None:
                found.append((other, ref))
    check(len(found) == 1, 'unresolved/ambiguous symbol ' + symbol.name)
    return found[0]


def fn_at(objects, obj, sym):
    other, (sec, off, size) = resolve(objects, obj, sym)
    fn, = [f for f in other.funcs if f[3] == sec and f[4] == off]
    return other, fn


def compare_body(body, target, rels):
    check(len(body) == len(target), 'extent mismatch')
    mask = set()
    for off, kind, sym, add in rels:
        check(kind in (2, 4, 9) and add == -4 and body[off:off+4] == bytes(4), 'RELA field')
        check(0 <= off <= len(body)-4, 'RELA bounds')
        mask.update(range(off, off+4))
    check(len(mask) == 4*len(rels), 'overlapping fields')
    dif = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
    check(not set(dif)-mask, 'non-relocation byte differences')
    return dif, mask


def qualify(objects, target):
    choices = [(o, f) for o in objects for f in o.funcs
               if '15SealedBlockWire' in f[0] and '9visit_seq' in f[0] and '15SeqDeserializer' in f[0]]
    obj, fn = choices[0]
    check(len(choices) == 1, 'reader selection')
    name, body, rels, _, _ = fn
    check(target.fde.get(START) == END, 'complete target FDE')
    dif, mask = compare_body(body, target.read(START, END-START), rels)
    check(len(rels) == 10, 'reader relocation count')
    bindings, reverse, rows, data_records, callbacks = {}, {}, [], [], []
    bydest = {}

    def bind(o, s, dest):
        key = symbol_key(o, s)
        check(bindings.setdefault(key, dest) == dest, 'one symbol split over destinations')
        check(reverse.setdefault(dest, key) == key, 'different symbols share a destination')
        return key

    for off, kind, sym, add in rels:
        dest = START+off+4+struct.unpack('<i', target.read(START+off, 4))[0]
        check(dest in ROLES, 'unknown reader destination')
        want_kind, role = ROLES[dest]
        check(kind == want_kind and (role is None or role in sym.name), 'wrong callee role')
        key = bind(obj, sym, dest)
        rows.append(dict(offset=off, width=4, kind=kind, addend=add, object_symbol=key, target=dest))
        bydest[dest] = sym
    check(len(bindings) == len(ROLES), 'reader bijection')

    def data(o, sym, dest, length=None):
        owner, (sec, start, size) = resolve(objects, o, sym)
        buf = owner.bytes(sec)
        size = length if length is not None else size or len(buf)-start
        ours, theirs = buf[start:start+size], target.read(dest, size)
        check(len(ours) == len(theirs) == size, 'data extent')
        rel = [(p-start, k, s, a) for p, (k, s, a) in owner.relocs[sec].items() if start <= p < start+size]
        mutable = bytearray(theirs)
        nested = []
        for pos, k, s, a in rel:
            check(k == 1 and a == 0 and pos+8 <= size, 'data pointer RELA')
            check(ours[pos:pos+8] == bytes(8), 'unplaced data pointer')
            dest2 = target.rel.get(dest+pos)
            check(dest2 is not None, 'missing target pointer relocation')
            mutable[pos:pos+8] = bytes(8)
            nested.append((pos, s, dest2))
        check(ours == mutable, 'referenced data differs')
        data_records.append(dict(target=dest, length=size, data_hex=ours.hex(),
                                 pointers=[dict(offset=p, symbol=s.name or symbol_key(owner,s), target=d) for p,s,d in nested]))
        return owner, nested

    # &str message: verify both the reference record and all 38 characters.
    o, pointers = data(obj, bydest[0x641d020], 0x641d020, 16)
    check(len(pointers) == 1 and pointers[0][0] == 0, 'expected-length string pointer')
    data(o, pointers[0][1], pointers[0][2], 38)
    # Both Expected vtables: complete scalar slots and the formatting callback.
    for addr, length in [(0x641ce90, 32), (0x642c538, 32)]:
        o, pointers = data(obj, bydest[addr], addr, length)
        check(len(pointers) == 1 and pointers[0][0] == 24, 'Expected vtable slots')
        _, sym, dst = pointers[0]
        owner, f = fn_at(objects, o, sym)
        check(target.fde.get(dst) == dst+len(f[1]), 'formatting callback FDE')
        delta, _ = compare_body(f[1], target.read(dst, len(f[1])), f[2])
        callback_rows = []
        for off, kind, s, add in f[2]:
            check(kind == 2, 'unexpected callback relocation')
            at = dst+off+4+struct.unpack('<i', target.read(dst+off,4))[0]
            # The visitor callback is a tail call via the Formatter vtable;
            # its only relocation is the 23-byte expected-type string.
            data(owner, s, at, 23)
            callback_rows.append(dict(offset=off, target=at, symbol=s.name))
        callbacks.append(dict(target=dst, symbol=f[0], size=len(f[1]), raw_diffs=delta, relocations=callback_rows))
    # Rust 1.95 encoded format string; includes every byte, not just printable text.
    data(obj, bydest[0x44f07a], 0x44f07a, 30)
    # Source Location: the full vendored file name, line 1096 and column 17.
    o, pointers = data(obj, bydest[0x642e2b8], 0x642e2b8, 24)
    check(len(pointers) == 1 and pointers[0][0] == 0, 'Location pointer')
    data(o, pointers[0][1], pointers[0][2], 64)
    # Bound helper code, without granting new windows or transitive callee credit.
    helpers = []
    for dst in (0x17fbb40, 0x18be120, 0x2d49fb0):
        owner, f = fn_at(objects, obj, bydest[dst])
        check(target.fde.get(dst) == dst+len(f[1]), 'helper FDE')
        delta, _ = compare_body(f[1], target.read(dst, len(f[1])), f[2])
        helpers.append(dict(target=dst, symbol=f[0], size=len(f[1]), raw_diffs=delta))
    got = {slot: target.rel[slot] for slot in (0x64dfed0, 0x64df520)}
    check(all(dst in target.fde for dst in got.values()), 'GOT callee FDE')
    return body, dict(target_sha256=SHA, start=START, end=END, source_sha256=sha(body),
                      target_body_sha256=sha(target.read(START,END-START)), symbol=name,
                      raw_equal=len(body)-len(dif), raw_diff_offsets=dif,
                      non_relocation_equal=len(body)-len(mask), non_relocation_diffs=0,
                      relocations=rows, data=data_records, callbacks=callbacks,
                      helpers=helpers, got=got)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--rebuild', action='store_true', required=True)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    print(HERE.name, SHA, flush=True)
    print(subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True), flush=True)
    target = elf.Target()
    frames = subprocess.check_output(['readelf', '-wf', ROOT/'artifacts/node/115/hl-node'])
    check(re.search(rb'FDE .*?pc=0*1802490\.\.0*1802571', frames), 'readelf FDE')
    objects = compile_source(tests=True)
    body, result = qualify(objects, target)
    print(json.dumps(result, indent=2), flush=True)
    again, repeated = qualify(compile_source(), target)
    check(body == again and result == repeated, 'second isolated source build differs')
    print('second source build identical', flush=True)
    for variant in ('no-override', 'wrong-expected'):
        other = compile_source(variant)
        try:
            qualify(other, target)
        except ValueError as error:
            print('source variant', variant, 'rejected:', error, flush=True)
        else:
            raise ValueError('accepted source variant ' + variant)
    def corrupt(address):
        bad = copy.copy(target)
        for va, off, size, kind in target.sec.values():
            if va <= address < va+size:
                b = bytearray(target.raw)
                b[off+address-va] ^= 1
                bad.raw = bytes(b)
                return bad
        raise ValueError('control address')
    controls = [('opcode', START), ('callee', START+0x2e),
                ('format bytes', 0x44f07a), ('vtable size', 0x642c540),
                ('Location line', 0x642e2c8), ('path', target.rel[0x642e2b8])]
    for label, address in controls:
        try:
            qualify(objects, corrupt(address))
        except ValueError as error:
            print('corruption', label, 'rejected:', error, flush=True)
        else:
            raise ValueError('accepted corruption ' + label)
    bad = copy.copy(target)
    bad.rel = dict(target.rel)
    bad.rel[0x642c550] = target.rel[0x641cea8]
    try:
        qualify(objects, bad)
    except ValueError as error:
        print('swapped Expected callback rejected:', error, flush=True)
    else:
        raise ValueError('accepted swapped Expected callback')
    if args.write:
        (HERE/'body.bin').write_bytes(body)
        (HERE/'records.json').write_text(json.dumps(result,indent=2)+'\n')
    check((HERE/'body.bin').read_bytes() == body, 'stale compiled body')
    check(json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204) == json.loads(json.dumps(result)), 'stale records')


if __name__ == '__main__':
    main()
