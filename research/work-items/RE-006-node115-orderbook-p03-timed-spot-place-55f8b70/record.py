"""Static comparison of the node 115 timed spot order placement 0x55f8b70 and its ExM copies (partial, unequal extent).

lib_jem.rs is built as an rlib at 256 codegen units with a jemalloc-shaped allocator shim, then a throwaway bin links it
with -Clto=thin -Csave-temps (rustc 1.95.0); the post-LTO object of the ob_jem crate is read. Nothing built is run.
"""
import argparse
import difflib
import json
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

TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
BASE = ['rustc', '+1.95.0', '--edition=2021']
FLAGS = ['-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'embed-bitcode=yes']
MAIN = 'fn main() {\n    std::hint::black_box(ob_jem::KEEP);\n}\n'
TARGETS = {0x55F8B70: ('t55f8b70', 1813), 0x55F9290: ('t55f9290', 1813), 0x2C6B3B0: ('t55f9290', 1813)}
REG = re.compile(r'\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def run(args, cwd):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True, cwd=cwd)
    require(r.returncode == 0, r.stderr[-3000:])
    return r.stdout


def build(out):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    require(run(BASE[:2] + ['--version'], out).strip() == TOOLCHAIN, 'toolchain')
    run(BASE + FLAGS + ['--crate-name', 'ob_jem', '--crate-type=rlib', '-C', 'relocation-model=pie',
                        '-C', 'codegen-units=256', HERE / 'lib_jem.rs', '--out-dir', out], out)
    (out / 'main.rs').write_text(MAIN)
    run(BASE + FLAGS + ['--crate-type=bin', '--extern', 'ob_jem=%s' % (out / 'libob_jem.rlib'), '-L',
                        'dependency=%s' % out, '-C', 'lto=thin', '-C', 'save-temps', '--emit=obj,link',
                        '-C', 'link-arg=-Wl,--unresolved-symbols=ignore-all', out / 'main.rs', '--out-dir', out], out)
    found = {}
    for file in sorted(out.glob('main.ob_jem.*.rcgu.o')):
        obj = LocalData(file.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])
        for off, info, _, idx, value, size in obj.symbols:
            name = strings[off:strings.index(0, off)].decode()
            m = re.search(r'_(t[0-9a-f]{7})17h', name)
            if info & 15 != 2 or not size or not m:
                continue
            require(value == 0 and size == obj.secs[idx]['size'], name)
            require(m.group(1) not in found, 'one body per token')
            found[m.group(1)] = (name, obj.read(idx))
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
    found = build(out / 'main')
    require(sorted(found) == ['t55f8b70', 't55f9290'], 'two timed bodies')
    blob, offsets = bytearray(), {}
    for tok in ('t55f8b70', 't55f9290'):
        offsets[tok] = len(blob)
        blob += found[tok][1]
    records = []
    for start, (tok, size) in sorted(TARGETS.items(), key=lambda kv: (kv[1][0], kv[0])):
        native = target.body(start)
        require(len(native) == size, hex(start))
        name, body = found[tok]
        cmp = shape(body, native, start)
        print(hex(start), 'target', len(native), 'frame', frame(native), '| built', len(body), 'frame', frame(body),
              sha(body), json.dumps(cmp, sort_keys=True))
        records.append(dict(start=start, end=start + len(native), target_body_sha256=sha(native), symbol=name,
                            source_offset=offsets[tok], source_length=len(body), source_body_sha256=sha(body),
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
