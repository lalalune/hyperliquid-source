"""Static comparison of the node 115 order-link twins: adopt 0x58edb20 (spot) / 0x58ee320 (perp) and link 0x58f87f0 (spot) /
0x58f8d30 (perp) (partial, unequal extent).

book.rs is built with the build() of RE-006-node115-orderbook-p03-lifecycle/census.py (rustc 1.95.0, rlib at 1 codegen
units, thin-LTO bin, post-LTO object read). Nothing built is run.
"""
import argparse
import difflib
import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from dispatch import Target, require, sha

_spec = importlib.util.spec_from_file_location('census', HERE.parent / 'RE-006-node115-orderbook-p03-lifecycle' / 'census.py')
census = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census)
census.HERE = HERE
census.UNITS = '1'
TOOLCHAIN = census.TOOLCHAIN
TARGETS = {0x58EDB20: 2033, 0x58EE320: 2033, 0x58F87F0: 1342, 0x58F8D30: 1342}
REG = re.compile(r'\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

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
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    found = census.build(str(out))
    blob, records = bytearray(), []
    for start, size in sorted(TARGETS.items()):
        require(start in found, hex(start))
        native = target.body(start)
        require(len(native) == size, hex(start))
        name, body, _ = found[start]
        off = len(blob)
        blob += body
        cmp = shape(body, native, start)
        print(hex(start), 'target', len(native), 'frame', frame(native), '| built', len(body), 'frame', frame(body),
              sha(body), json.dumps(cmp, sort_keys=True))
        records.append(dict(start=start, end=start + len(native), target_body_sha256=sha(native), symbol=name,
                            source_offset=off, source_length=len(body), source_body_sha256=sha(body),
                            comparison_mode='extent-mismatch', target_frame=frame(native), built_frame=frame(body),
                            instruction_alignment=cmp))
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=records)
    for fname, data in (('bodies.bin', bytes(blob)), ('compiled.json', (json.dumps(result, indent=2, sort_keys=True) + chr(10)).encode())):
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
