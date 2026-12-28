"""RE-002 #3929. Run from the repo root. No target or probe execution."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import tomllib

from elftools.elf.elffile import ELFFile


def check(ok, context):
    if not ok:
        raise ValueError(context)


def sha(data):
    return hashlib.sha256(data).hexdigest()


root = Path('src/node115-l1-block-number-precompile')
vendor = root / 'vendor'
dunce = vendor / 'dunce-1.0.5'
macro = vendor / 'alloy-sol-macro-1.8.1'
parser = vendor / 'alloy-sol-macro-input-1.8.1'
lock = tomllib.loads((root / 'Cargo.lock').read_text())['package']
chain = ['node115-l1-block-number-precompile', 'alloy-sol-types',
         'alloy-sol-macro', 'alloy-sol-macro-input', 'dunce']
for name, dep in zip(chain, chain[1:]):
    pkg, = [p for p in lock if p['name'] == name]
    check(dep in pkg['dependencies'], dep)
check(tomllib.loads((macro / 'Cargo.toml').read_text())['lib']['proc-macro'], 'macro')
check('parse_macro_input!(input as alloy_sol_macro_input::SolInput)' in
      (macro / 'src/lib.rs').read_text(), 'parse')
source = (parser / 'src/input.rs').read_text()
pos = [source.index(s) for s in ('Self::parse_abigen(', 'if is_path {',
       'dir.join(p)', 'dunce::canonicalize(&p)', 'std::fs::read_to_string(&p)')]
check(pos == sorted(pos), 'parser sequence')
check(tomllib.loads((dunce / 'Cargo.toml').read_text())['package']['version'] == '1.0.5',
      'vendor')
print('independent lock', ' -> '.join(chain), '1.0.5')
for p in (dunce / 'src/lib.rs', parser / 'src/input.rs'):
    print(p.relative_to(vendor), sha(p.read_bytes()))

probe = b"""
use std::{io, path::PathBuf};
#[no_mangle] pub fn via(p: &PathBuf) -> io::Result<PathBuf> { dunce::canonicalize(p) }
#[no_mangle] pub fn direct(p: &PathBuf) -> io::Result<PathBuf> { std::fs::canonicalize(p) }
"""
with tempfile.TemporaryDirectory(dir='work') as temp:
    d = Path(temp).resolve()
    env = dict(os.environ, TMPDIR=str(d), RUSTUP_NO_UPDATE_CHECK='1')
    rust = ['rustc', '+1.95.0', '--target', 'x86_64-unknown-linux-gnu',
            '--edition=2021', '-O', '--out-dir', str(d)]
    subprocess.run(rust + ['--crate-type=rlib', '--crate-name=dunce',
                   str(dunce / 'src/lib.rs')], check=True, env=env)
    subprocess.run(rust + ['--crate-type=lib', '--crate-name=probe', '--extern',
                   'dunce=' + str(d / 'libdunce.rlib'), '--emit=obj', '-'],
                   input=probe, check=True, env=env)
    obj = ELFFile(io.BytesIO((d / 'probe.o').read_bytes()))
    results = []
    for name in ('via', 'direct'):
        sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
        sec = obj.get_section(sym['st_shndx'])
        rel = obj.get_section_by_name('.rela' + sec.name)
        r, = rel.iter_relocations()
        dest = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name
        results.append((sec.data(), r['r_offset'], r['r_info_type'], r['r_addend'], dest))
    code, off, kind, add, dest = results[0]
    check(results[0] == results[1] and len(code) == 17 and (off, kind, add) == (13, 9, -4)
          and dest.endswith('3std3sys2fs12canonicalize'), 'Linux probe')
    print('rustc 1.95.0 via=direct', code.hex(), 'GOTPCREL +13', dest, '-4')

b = Path('artifacts/node/115/hl-node').read_bytes()
check(sha(b) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'ELF')
print('node115', sha(b))
elf = ELFFile(io.BytesIO(b))
loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(a, n):
    s, = [s for s in loads if s['p_vaddr'] <= a and a+n <= s['p_vaddr']+s['p_filesz']]
    i = s['p_offset'] + a - s['p_vaddr']
    return b[i:i+n]


def rip(pc, opcode):
    op = bytes.fromhex(opcode)
    check(read(pc, len(op)) == op, hex(pc))
    end = pc + len(op) + 4
    return end + int.from_bytes(read(end-4, 4), 'little', signed=True)


rels = list(struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()))


def binding(slot, expect):
    (info, addend), = [(i, x) for a, i, x in rels if a == slot]
    if info == 8:
        value = addend
    else:
        check(info & 0xffffffff == 6 and addend == 0, 'GLOB_DAT')
        value = elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name
    check(value == expect, hex(slot))
    print('slot', hex(slot), '->', hex(value) if isinstance(value, int) else value)


caller, alloc, fn, canon = 0x5c6c280, 0x5c78b50, 0x5cad650, 0x5c9f510
windows = json.loads(Path('research/byte-windows/dep-rust-std.json').read_bytes())['windows']
bodies = {}
for a, fde, marker in [(caller, 0x13cbb54, '5Cache11with_global'),
                       (0x5c74b90, 0x13cc034, 'drop_in_place'),
                       (alloc, 0x13cc31c, '7PathBuf'), (fn, 0xfe3764, '4CStr'),
                       (canon, 0xfe2760, '4unix12canonicalize'),
                       (0x5c78cd0, 0x13cc390, '8FileAttr')]:
    w, = [w for w in windows if w['start'] == a]
    delta, size = struct.unpack('<iI', read(fde+8, 8))
    check(fde+8+delta == a and a+size == w['end'] and marker in w['label'], 'FDE')
    if a in (caller, alloc):
        # Replay the partial input and separately authenticate its full placement.
        placed = w['source']
        offset = placed['offset']
        data = Path(placed['path']).read_bytes()[offset:offset+size]
        check(placed['length'] == size and sha(data) == placed['body_sha256']
              and data == read(a, size), 'registered placement')
        old = w['prior_candidate']
        check(all(w[k] == old[k] for k in ('id', 'start', 'end', 'target', 'target_body_sha256')),
              'prior input identity')
        w = old
    s = w['source']
    raw = Path(s['path']).read_bytes()[s['offset']:][:s['length']]
    actual = read(a, size)
    check(size == len(raw) and sha(raw) == s['body_sha256'] and
          sha(actual) == w['target_body_sha256'], w['id'])
    diff = [i for i in range(size) if raw[i] != actual[i]]
    check(len(diff) == {caller: 659, alloc: 3}.get(a, 0), 'difference count')
    print(w['id'], 'fde', hex(fde), size, 'source', sha(raw), 'target', sha(actual),
          'different', len(diff))
    bodies[a] = raw

check(read(rip(0x5c6c786, '488d35'), 14) == b'.gnu_debuglink', 'debuglink')
check(rip(0x5c6c798, '0f84') == 0x5c6cc72 and
      read(0x5c6ccc5, 2).hex() == '746a', 'name match and terminator')
binding(rip(0x5c6c790, 'ff15'), 'bcmp')
binding(rip(0x5c6cd7a, 'ff15'), 'memcpy')
binding(rip(0x5c6cd9a, 'ff15'), 0x167e030)
binding(rip(canon+19, 'ff15'), 'realpath')
check(read(canon+14, 5).hex() == '4889f731f6', 'realpath(path,NULL)')
check(rip(fn+12, 'e8') == canon, 'Fn call')
slot = rip(0x5c78ce9, 'ff15')
binding(slot, 0x141e960)
error = rip(alloc+0x5f, '488d0d')
binding(error, 0x948f33)
check(read(error+8, 8) == struct.pack('<Q', 42) and
      read(0x948f33, 42) == b'file name contained an unexpected NUL byte', 'NUL')
check(rip(0x5c6cd60, '0f87') == 0x5c6fb00 and rip(0x5c6fb24, 'e9') == 0x5c6cdf6
      and read(0x5c6cdab, 2).hex() == '7536', 'split')


def compare(base, start, end, fields):
    candidate = bytearray(bodies[base][start-base:end-base])
    target = read(start, end-start)
    before = [i for i in range(len(target)) if target[i] != candidate[i]]
    for pc, opcode, dest in fields:
        op = bytes.fromhex(opcode)
        i = pc-start+len(op)
        check(candidate[pc-start:i+4] == op + bytes(4), 'expected empty rel32')
        struct.pack_into('<i', candidate, i, dest-(start+i+4))
        print(hex(pc), candidate[pc-start:i+4].hex(), '->', hex(dest))
    check(candidate == target, 'linked range')
    print(hex(start), hex(end), 'changed', len(before), 'exact', len(target), sha(target))
    for pc, opcode, dest in fields:
        wrong = {fn: 0x5cad670, alloc: 0x5c78cd0, slot: 0x64df6f8}.get(dest, dest+1)
        corrupt = candidate.copy()
        i = pc-start+len(bytes.fromhex(opcode))
        struct.pack_into('<i', corrupt, i, wrong-(start+i+4))
        check(corrupt != target, 'accepted corrupt field')
        print('reject', hex(pc), '->', hex(wrong))
    return len(before)


compare(alloc, alloc, alloc+184, [(0x5c78b69, 'ff15', slot)])
changed = compare(caller, 0x5c6cd31, 0x5c6cdce, [(0x5c6cdad, '488d05', error)])
changed += compare(caller, 0x5c6cde3, 0x5c6ce3a,
                   [(0x5c6cdf1, 'e8', canon), (0x5c6ce13, 'e8', 0x5c74b90)])
changed += compare(caller, 0x5c6fb00, 0x5c6fb29,
                   [(0x5c6fb00, '488d0d', fn), (0x5c6fb1f, 'e8', alloc)])
print('caller residual differences', 659-changed, 'of 15901')
for pc, n in [(0x5c6cd59, 13), (0x5c6cd80, 13), (0x5c6cda0, 13),
              (0x5c78b7b, 25), (fn, 27), (0x5c6cdf6, 22)]:
    print(hex(pc), read(pc, n).hex())
threshold = int.from_bytes(read(0x5c6cd5c, 4), 'little')
check(threshold == 383 and read(0x5c6cd59, 3).hex() == '4981fe', 'cmp r14')
for length in (383, 384):
    print('length', length, 'stack' if length <= threshold else 'allocating')
