"""Static comparison of the node #115 timed perp order placement, ExM twins 0x2c6a640 and 0x55f7090 (equal extent).

timed.rs is compiled once as a bin without --cfg exl (ExM layout) (rustc 1.95.0, -Clto=thin -Csave-temps,
-Cllvm-args=-import-instr-limit=30, no real link: -Clinker=true). The post-LTO object holding the `vv_`
timing wrapper is read. Nothing built is run. Lengths are equal: the bytes go through byte_progress.compare
(PC-relative relocation fields masked), and the instruction alignment of the v2 packet is kept as a second view.
Without --write the script checks that bodies.bin and records.json are reproduced exactly.
"""
import argparse
import collections
import difflib
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools')]
import byte_progress
import elf_index

TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings',
         '-Clto=thin', '-Csave-temps', '--crate-name=p', '-Cdefault-linker-libraries=no',
         '-Cllvm-args=-import-instr-limit=30', '-Clinker=true']
TARGETS, SIZE = (0x2C6A640, 0x55F7090), 1834
PCREL = {2, 4, 9, 41, 42}
REG = re.compile(r'\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(args, cwd):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd)
    if r.returncode:
        sys.exit(r.stderr[-3000:])
    return r.stdout


def functions(obj):
    """Yield (name, body, relocations) for each whole-section STT_FUNC of an ELF64 relocatable object."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    entsize, count, _ = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * entsize) for i in range(count)]
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    strs = obj[sh[sh[symtab][6]][4]:][:sh[sh[symtab][6]][5]]
    relocs = {}
    for s in sh:
        if s[1] == 4:
            relocs.setdefault(s[7], []).extend(
                struct.unpack_from('<QQq', obj, p) for p in range(s[4], s[4] + s[5], 24))
    for pos in range(sh[symtab][4], sh[symtab][4] + sh[symtab][5], 24):
        name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', obj, pos)
        if info & 15 != 2 or not 0 < shndx < count or value or sh[shndx][5] != size or not size:
            continue
        rows = [dict(offset=o, kind=i & 0xffffffff, addend=a) for o, i, a in relocs.get(shndx, [])]
        yield (strs[name:strs.index(0, name)].decode(), obj[sh[shndx][4]:sh[shndx][4] + size],
               sorted(rows, key=lambda r: r['offset']))


def build(out):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    if run(['rustc', '+1.95.0', '--version'], out).strip() != TOOLCHAIN:
        sys.exit('toolchain')
    shutil.copy(HERE / 'timed.rs', out / 'p.rs')
    run(FLAGS + ['p.rs', '-o', 'p'], out)
    hits = [f for o in sorted(out.glob('*.rcgu.o')) for f in functions(o.read_bytes()) if 'vv_' in f[0]]
    if len(hits) != 1:
        sys.exit('expected one vv_ body, found %d' % len(hits))
    name, body, rel = hits[0]
    if any(r['kind'] not in PCREL for r in rel):
        sys.exit('non PC-relative relocation')
    return name, body, rel


def listing(body, base, regs, offsets=False):
    rows = []
    for i in MD.disasm(body, base):
        o = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip', i.op_str)
        if i.mnemonic == 'call' or i.mnemonic.startswith('j'):
            o = re.sub(r'0x[0-9a-f]+', 'L', o)
        if not regs:
            o = REG.sub('R', o)
        if offsets:
            o = re.sub(r'(rsp|rbx) \+ 0x[0-9a-f]+', r'\1 + X', o)
        rows.append(i.mnemonic + ' ' + o)
    return rows


def shape(body, native, start):
    out = {}
    for key, regs in (('operands_exact', True), ('registers_masked', False)):
        a, b = listing(native, start, regs), listing(body, 0, regs)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        out[key] = dict(target_instructions=len(a), built_instructions=len(b),
                        equal_instructions=sum(x.size for x in sm.get_matching_blocks()))
    # Multiset of instructions with call/jump/rip targets and rsp/rbx displacements masked: what remains
    # different once stack-slot placement is ignored.
    a = collections.Counter(listing(native, start, True, True))
    b = collections.Counter(listing(body, 0, True, True))
    out['slot_offsets_masked_multiset'] = dict(target_only=sorted((a - b).elements()),
                                               built_only=sorted((b - a).elements()))
    return out


def frame(body):
    i = [x for x in MD.disasm(body[:32], 0) if x.mnemonic == 'sub' and x.op_str.startswith('rsp')]
    return i[0].op_str.split(', ')[1] if i else None


def audit(out, write):
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if sha(node) != TARGET_SHA:
        sys.exit('target digest')
    text = [s for s in elf_index.sections(node) if s['name'] == '.text'][0]
    name, body, rel = build(out)
    if len(body) != SIZE:
        sys.exit('built length %d, expected %d' % (len(body), SIZE))
    records = []
    for start in TARGETS:
        off = text['offset'] + start - text['address']
        native = node[off:off + SIZE]
        cmp = byte_progress.compare(body, native, rel)
        diff = cmp['non_relocation_difference_offsets']
        shape_ = shape(body, native, start)
        print(hex(start), 'target', len(native), 'frame', frame(native), '| built', len(body), 'frame', frame(body),
              'relocations', len(rel), 'raw_equal', cmp['raw_equal'], 'non-relocation differences', len(diff),
              ('%#x-%#x' % (diff[0], diff[-1])) if diff else '', sha(body))
        print(json.dumps(shape_['operands_exact'], sort_keys=True))
        records.append(dict(start=start, end=start + SIZE, target_body_sha256=sha(native), symbol=name, build='exm',
                            source_offset=0, source_length=len(body), source_body_sha256=sha(body),
                            target_frame=frame(native), built_frame=frame(body), relocations=rel,
                            non_relocation_difference_offsets=diff, instruction_alignment=shape_))
    result = dict(target_sha256=TARGET_SHA, toolchain=TOOLCHAIN, flags=FLAGS[3:], records=records)
    for fname, data in (('bodies.bin', body), ('records.json', (json.dumps(result, indent=1, sort_keys=True) + '\n').encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        if path.read_bytes() != data:
            sys.exit('%s not reproduced' % fname)
        print(fname, sha(data))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    audit(a.out.resolve(), a.write)
