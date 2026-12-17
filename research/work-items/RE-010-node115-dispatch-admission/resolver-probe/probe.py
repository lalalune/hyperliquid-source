"""Narrow the two-hop override resolver 0x2a8ab70 by source form and helper placement.

Builds model.rs with each resolve body of variants.json twice:
  local: the ring search helper ext.rs is a module of the same crate, so LLVM
         sees its body and infers readonly/nocapture on the key pointer;
  cross: ext.rs is a separate rlib, so the helper is opaque at the call site.
Diffs each resolve body with the target by instruction (RIP, branch and call
immediates normalized), once with registers exact and once with registers
normalized, and records the stack reservation. Writes probe.json.
Inference tool, not a source rebuild. Static only; no captured binary runs.
"""
import difflib
import json
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

Q = Path(__file__).resolve().parent
sys.path.insert(0, str(Q.parent))
import verify as v

VA = 0x2a8ab70
SIZE = 741
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes']
REG = re.compile(r'\b(r[a-z0-9]+|e[a-z]+|[a-d][lh]|[sd]il|[sb]pl|xmm\d+)\b')


def norm(i, regs):
    o = re.sub(r'0x[0-9a-f]+', 'N', i.op_str)
    if regs and 'rip' not in o:
        o = REG.sub('R', o)
    return i.mnemonic + ' ' + o


def frame(ins):
    for i in ins[:12]:
        if i.mnemonic == 'sub' and i.op_str.startswith('rsp, '):
            return i.op_str.split(', ')[1]


def compare(target, body):
    cs = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
    ti, si = list(cs.disasm(target, 0)), list(cs.disasm(body, 0))
    out = dict(size=len(body), body_sha256=v.digest(body), frame=frame(si))
    for regs in (False, True):
        sm = difflib.SequenceMatcher(None, [norm(i, regs) for i in ti],
                                     [norm(i, regs) for i in si], autojunk=False)
        hunks = []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == 'equal':
                continue
            hunks.append(dict(tag=tag,
                              target=['%x %s %s' % (i.address, i.mnemonic, i.op_str) for i in ti[i1:i2]],
                              rust=['%x %s %s' % (i.address, i.mnemonic, i.op_str) for i in si[j1:j2]]))
        key = 'normalized_registers' if regs else 'exact_registers'
        out[key] = dict(hunks=len(hunks), diff=hunks)
    return out


def build(d, name, body, mode):
    ext = (Q / 'ext.rs').read_text()
    if mode == 'cross':
        head = 'extern crate ext;'
        extra = ['--extern', 'ext=%s' % (d / 'libext.rlib')]
    else:
        head = 'mod ext {\n' + ext + '}'
        extra = []
    src = (Q / 'model.rs').read_text().replace('@EXT@', head).replace('@RESOLVE@', body)
    rs = d / ('%s_%s.rs' % (name, mode))
    rs.write_text(src)
    obj = d / ('%s_%s.o' % (name, mode))
    sp.run(FLAGS + ['--crate-name', 'resolver', '--crate-type=lib', '--emit=obj',
                    '-o', str(obj), str(rs)] + extra, check=True, capture_output=True)
    found = [b for n, b, _ in v.object_functions(obj.read_bytes()) if any('7resolve' in x for x in n)]
    assert len(found) == 1, (name, mode, len(found))
    return found[0]


def main():
    image = v.load_image()
    assert image.exact_fde(VA) == (VA, VA + SIZE)
    target = v.read(image, VA, SIZE)
    cs = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
    print('RE-010 #115', v.SHA256, sp.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    print('target 0x%x size %d frame %s sha256 %s' % (VA, SIZE, frame(list(cs.disasm(target, 0))), v.digest(target)))
    variants = json.loads((Q / 'variants.json').read_text())
    rows = {}
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        sp.run(FLAGS + ['--crate-name', 'ext', '--crate-type=rlib', '-o', str(d / 'libext.rlib'),
                        str(Q / 'ext.rs')], check=True, capture_output=True)
        for name, body in variants.items():
            for mode in ('local', 'cross'):
                first = build(d, name, body, mode)
                again = build(d, name, body, mode)
                assert first == again, (name, mode)
                r = compare(target, first)
                rows['%s/%s' % (name, mode)] = r
                print('%-24s %-5s size %3d frame %-4s hunks exact %2d normalized %2d raw_equal %s' % (
                    name, mode, r['size'], r['frame'], r['exact_registers']['hunks'],
                    r['normalized_registers']['hunks'], first == target))
    best = min(rows, key=lambda k: (rows[k]['exact_registers']['hunks'], k))
    print('best', best)
    for h in rows[best]['exact_registers']['diff']:
        print('==', h['tag'])
        for line in h['target']:
            print('  T', line)
        for line in h['rust']:
            print('  S', line)
    out = dict(target=dict(va=hex(VA), size=SIZE, sha256=v.digest(target)), best=best, variants=rows)
    (Q / 'probe.json').write_text(json.dumps(out, indent=1, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
