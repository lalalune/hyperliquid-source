"""Narrow the two-hop override resolver 0x2a8ab70 by source form and helper placement.

Builds model.rs with each resolve body of variants.json in four modes:
  local:      the ring search helper ext.rs is a module of the same crate, so
              LLVM sees its body and infers readonly/nocapture on the key;
  cross:      ext.rs is a separate rlib, so the helper is opaque at the call;
  local_cell, cross_cell: the same with ext_cell.rs, whose Account holds a
              Cell<u64> at +0x98 (same size and target offset, not Freeze).
Three metrics per body: raw-text hunks (instruction text with only RIP
displacements and call/branch targets masked, so stack offsets and the frame
size count), and hunks with every immediate masked, registers exact or
normalized. Also bytes equal at the same offset.
Linked mode (best variant only): ext_cell.rs as a module of a binary crate
built with -Clto=thin -Ccodegen-units=16 and linked by the default system
linker; the resolve symbol is read from the executable's symbol table. This
models a same-crate helper in another codegen unit (direct call). Nothing
built here is executed. Writes probe.json.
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


def raw(i):
    o = i.op_str
    if 'rip' in o:
        o = re.sub(r'rip( [+-] 0x[0-9a-f]+)?', 'rip+R', o)
    if i.mnemonic.startswith('j') or i.mnemonic == 'call':
        o = re.sub(r'^0x[0-9a-f]+$', 'T', o)
    return i.mnemonic + ' ' + o


def compare(target, body):
    cs = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
    ti, si = list(cs.disasm(target, 0)), list(cs.disasm(body, 0))
    out = dict(size=len(body), body_sha256=v.digest(body), frame=frame(si),
               same_offset_bytes=sum(a == b for a, b in zip(target, body)))
    for regs in ('raw', False, True):
        f = raw if regs == 'raw' else (lambda i, r=regs: norm(i, r))
        sm = difflib.SequenceMatcher(None, [f(i) for i in ti], [f(i) for i in si], autojunk=False)
        hunks = []
        unmatched = [0, 0]
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == 'equal':
                continue
            unmatched[0] += i2 - i1
            unmatched[1] += j2 - j1
            hunks.append(dict(tag=tag,
                              target=['%x %s %s' % (i.address, i.mnemonic, i.op_str) for i in ti[i1:i2]],
                              rust=['%x %s %s' % (i.address, i.mnemonic, i.op_str) for i in si[j1:j2]]))
        key = 'raw_text' if regs == 'raw' else ('normalized_registers' if regs else 'exact_registers')
        out[key] = dict(hunks=len(hunks), unmatched_target=unmatched[0], unmatched_rust=unmatched[1], diff=hunks)
    return out


def build(d, name, body, mode):
    cell = mode.endswith('_cell')
    ext = (Q / ('ext_cell.rs' if cell else 'ext.rs')).read_text()
    if mode.startswith('cross'):
        head = 'extern crate ext;'
        extra = ['--extern', 'ext=%s' % (d / ('libextcell.rlib' if cell else 'libext.rlib'))]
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


MAIN = """
fn main() {
    let ex: &'static Exchange = Box::leak(Box::new(Exchange { prefix: [0; 0x90], spot: [0; 48],
        other: [0; 0xa18 - 0x90 - 48], map: Map::Small(Default::default()) }));
    let u: User = std::hint::black_box([1; 20]);
    std::hint::black_box(resolve(std::hint::black_box(ex), &u));
}
"""


def linked(d, body):
    ext = (Q / 'ext_cell.rs').read_text()
    src = (Q / 'model.rs').read_text().replace('@EXT@', 'mod ext {\n' + ext + '}')
    src = src.replace('@RESOLVE@', '#[inline(never)]\n' + body) + MAIN
    rs = d / 'linked.rs'
    rs.write_text(src)
    exe = d / 'linked'
    sp.run(FLAGS + ['-Clto=thin', '-Ccodegen-units=16', '-o', str(exe), str(rs)],
           check=True, capture_output=True)
    from elftools.elf.elffile import ELFFile
    with open(exe, 'rb') as fh:
        elf = ELFFile(fh)
        syms = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
                if '7resolve' in s.name and s['st_info']['type'] == 'STT_FUNC']
        assert len(syms) == 1, len(syms)
        text = elf.get_section_by_name('.text')
        off = syms[0]['st_value'] - text['sh_addr']
        return text.data()[off:off + syms[0]['st_size']]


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
        sp.run(FLAGS + ['--crate-name', 'ext', '--crate-type=rlib', '-o', str(d / 'libextcell.rlib'),
                        str(Q / 'ext_cell.rs')], check=True, capture_output=True)
        for name, body in variants.items():
            for mode in ('local', 'cross', 'local_cell', 'cross_cell'):
                first = build(d, name, body, mode)
                again = build(d, name, body, mode)
                assert first == again, (name, mode)
                r = compare(target, first)
                rows['%s/%s' % (name, mode)] = r
                print('%-24s %-10s size %3d frame %-4s same-offset bytes %3d raw unmatched T/S %2d/%2d hunks raw %2d exact %2d normalized %2d raw_equal %s' % (
                    name, mode, r['size'], r['frame'], r['same_offset_bytes'], r['raw_text']['unmatched_target'],
                    r['raw_text']['unmatched_rust'], r['raw_text']['hunks'],
                    r['exact_registers']['hunks'], r['normalized_registers']['hunks'], first == target))
    best = min(rows, key=lambda k: (rows[k]['raw_text']['unmatched_target'] + rows[k]['raw_text']['unmatched_rust'], k))
    print('best by raw-text unmatched instructions (target + rust)', best)
    with tempfile.TemporaryDirectory() as t:
        name = best.split('/')[0]
        first = linked(Path(t), variants[name])
        again = linked(Path(t), variants[name])
        assert first == again
    r = compare(target, first)
    rows['%s/linked_thinlto_cell' % name] = r
    calls = [x for h in r['raw_text']['diff'] for x in h['target'] + h['rust'] if ' call ' in x]
    print('%s linked_thinlto_cell size %d frame %s same-offset bytes %d raw unmatched T/S %d/%d hunks raw %d exact %d normalized %d call lines in diff %d' % (
        name, r['size'], r['frame'], r['same_offset_bytes'], r['raw_text']['unmatched_target'],
        r['raw_text']['unmatched_rust'], r['raw_text']['hunks'], r['exact_registers']['hunks'],
        r['normalized_registers']['hunks'], len(calls)))
    for h in r['raw_text']['diff']:
        print('==', h['tag'])
        for line in h['target']:
            print('  T', line)
        for line in h['rust']:
            print('  S', line)
    print('best (cross_cell) diff follows')
    for h in rows[best]['raw_text']['diff']:
        print('==', h['tag'])
        for line in h['target']:
            print('  T', line)
        for line in h['rust']:
            print('  S', line)
    out = dict(target=dict(va=hex(VA), size=SIZE, sha256=v.digest(target)), best=best, variants=rows)
    (Q / 'probe.json').write_text(json.dumps(out, indent=1, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
