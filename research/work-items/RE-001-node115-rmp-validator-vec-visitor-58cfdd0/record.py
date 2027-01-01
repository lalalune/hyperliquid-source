"""Static comparison of the node 115 serde VecVisitor<Validator> visit_seq over rmp_serde SeqAccess (0x58cfdd0; partial, unequal extent).

probe/ is a cargo workspace (crate l at 5 codegen units, bin m with thin LTO, rustc 1.95.0, offline, locked); the
post-LTO object of crate l is read. Nothing built is run.
"""
import argparse
import difflib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from dispatch import ROOT, LocalData, Target, require, sha

PROBE = HERE / 'probe'
TOKEN = 'VecVisitor$LT$T$GT$$u20$as$u20$serde_core..de..Visitor$GT$9visit_seq17h'
START, SIZE = 0x58CFDD0, 778
GOT_KINDS = (9, 41, 42)
REG = re.compile(r'\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def cargo(probe, out):
    shutil.rmtree(out, ignore_errors=True)
    env = {**os.environ, 'RUSTFLAGS': '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', 'CARGO_INCREMENTAL': '0'}
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--quiet', '--release', '--offline', '--locked', '-p', 'm',
                    '--manifest-path', probe / 'Cargo.toml', '--target-dir', out, '--', '-Csave-temps'],
                   cwd=ROOT, env=env, check=True)
    found = []
    for file in sorted((out / 'release/deps').glob('m-*.l-*.rcgu.o.rcgu.o')):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or TOKEN not in name_at(off) or not size:
                continue
            name = name_at(off)
            require(value == 0 and size == obj.secs[idx]['size'], name)
            fields = []
            for i, section in enumerate(obj.secs):
                if section['type'] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack('<QQq', obj.read(i)):
                    o, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]['name']
                    require(rinfo & 0xFFFFFFFF in (2, 4, *GOT_KINDS), (pos, ref))
                    fields.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            found.append((name, obj.read(idx), sorted(fields, key=lambda f: f[0]['offset'])))
    return found


def listing(body, base, regs):
    rows = []
    for i in MD.disasm(body, base):
        o = i.op_str
        if i.mnemonic == 'call' or i.mnemonic.startswith('j'):
            o = re.sub(r'0x[0-9a-f]+', 'L', o)
        o = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip', o)
        if not regs:
            o = REG.sub('R', o)
        rows.append(i.mnemonic + ' ' + o)
    return rows


def shape(body, native, start):
    out = {}
    for key, regs in (('operands_exact', True), ('registers_masked', False)):
        a, b = listing(native, start, regs), listing(body, 0, regs)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        out[key] = dict(target_instructions=len(a), built_instructions=len(b),
                        equal_instructions=sum(x.size for x in sm.get_matching_blocks()))
    return out


def frame(body):
    i = [x for x in MD.disasm(body[:32], 0) if x.mnemonic == 'sub' and x.op_str.startswith('rsp')]
    return i[0].op_str.split(', ')[1] if i else None


def audit(out, write):
    target = Target()
    print('node 115', sha(target.data))
    found = cargo(PROBE, out / 'main')
    hits = [(n, b) for n, b, _ in found if b'\xcc\xcc\x00\x00' in b and b'\x8b\x6e\x08' in b[:40]]
    require(len(hits) == 1, [len(b) for _, b in hits])
    (name, body), = hits
    native = target.body(START)
    require(len(native) == SIZE, 'size')
    cmp = shape(body, native, START)
    print(hex(START), 'target', len(native), 'frame', frame(native), '| built', len(body), 'frame', frame(body),
          sha(body), json.dumps(cmp, sort_keys=True))
    rec = dict(start=START, end=START + len(native), target_body_sha256=sha(native), symbol=name, source_offset=0,
               source_length=len(body), source_body_sha256=sha(body), comparison_mode='extent-mismatch',
               target_frame=frame(native), built_frame=frame(body), instruction_alignment=cmp)
    result = dict(target_sha256=sha(target.data), toolchain='rustc 1.95.0 (59807616e 2026-04-14)', records=[rec])
    for fname, data in (('bodies.bin', body), ('compiled.json', (json.dumps(result, indent=2, sort_keys=True) + chr(10)).encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
