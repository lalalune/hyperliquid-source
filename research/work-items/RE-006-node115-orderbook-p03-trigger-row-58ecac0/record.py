"""Static comparison of the node 115 spot trigger row builder 0x58ecac0..0x58ed0e1 (partial, unequal extent).

trigger.rs and amount.rs are byte copies of the MIT sources in RE-006-i3915-trigger-row and RE-006-i3915-trailing-text.
They are built with the flags of that packet (rustc 1.95.0, edition 2024, opt-level 3, overflow checks, PIE amount
rlib, PIC trigger staticlib at 4 codegen units, ThinLTO, save-temps) and the post-LTO body of trigger::normal is read
from the object. Nothing built is run. --variants rebuilds source variants and prints their sizes (negative results).
"""
import argparse
import difflib
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-abci-maintenance-identity'))
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
from dispatch import Target, require, sha

TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
START, SIZE = 0x58ECAC0, 1569
REG = re.compile(r'\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
FLAGS = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
H = chr(35)
PURR = 'lit::purr().to_owned()'
VARIANTS = {
    'string-from-literal': (PURR, 'String::from("PURR/USDC")'),
    'to-string': (PURR, 'lit::purr().to_string()'),
    'string-from': (PURR, 'String::from(lit::purr())'),
    'into': (PURR, 'lit::purr().into()'),
    'format-purr': (PURR, 'format!("{}", lit::purr())'),
    'no-cold-hint': ('std::hint::cold_path();', ''),
    'no-coin-newtype': ('let coin = Coin(name(&sym));', 'let coin = name(&sym);', '    coin: Coin,', '    coin: String,'),
    'name-inline-hint': (H + '[inline(always)]' + chr(10) + 'fn name', H + '[inline]' + chr(10) + 'fn name'),
    'key-inlined-into-name': ('let sym = key(m, i);' + chr(10) + '    let coin = Coin(name(&sym));',
                              'let coin = Coin(name(&key(m, i)));'),
}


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


def build(tmp, source):
    ver = subprocess.run(FLAGS[:2] + ['--version'], capture_output=True, text=True, check=True).stdout.strip()
    require(ver == TOOLCHAIN, ver)
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    (tmp / 'trigger.rs').write_text(source)
    def run(args):
        r = subprocess.run(args, capture_output=True, text=True, cwd=tmp)
        if r.returncode:
            raise SystemExit(r.stderr[-4000:])
    run(FLAGS + ['-Crelocation-model=pie', '--crate-type=rlib', '-Cembed-bitcode=yes', str(HERE / 'amount.rs')])
    run(FLAGS + ['-Crelocation-model=pic', '--crate-type=staticlib', '-Ccodegen-units=4', '-Clto=thin', '-Csave-temps',
                 '--crate-name', 'trigger', '--extern', 'amount=libamount.rlib', 'trigger.rs'])
    hits = []
    for p in sorted(tmp.glob('trigger.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if re.search(r'7trigger6normal17h[0-9a-f]{16}E$', s.name) and s['st_size']:
                data = elf.get_section(s['st_shndx']).data()
                hits.append((s.name, data[s['st_value']:s['st_value'] + s['st_size']]))
    require(len(hits) == 1, 'normal bodies: %d' % len(hits))
    return hits[0]


def audit(out, write):
    target = Target()
    print('node 115', sha(target.data))
    native = target.body(START)
    require(len(native) == SIZE, 'target size')
    name, body = build(out, (HERE / 'trigger.rs').read_text())
    cmp = shape(body, native, START)
    print(hex(START), 'target', len(native), 'frame', frame(native), '| built', len(body), 'frame', frame(body),
          sha(body), json.dumps(cmp, sort_keys=True))
    rec = dict(start=START, end=START + SIZE, target_body_sha256=sha(native), symbol=re.sub(r'17h[0-9a-f]{16}E$', 'E', name),
               source_offset=0, source_length=len(body), source_body_sha256=sha(body), comparison_mode='extent-mismatch',
               target_frame=frame(native), built_frame=frame(body), instruction_alignment=cmp)
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=[rec])
    for fname, data in (('bodies.bin', body), ('compiled.json', (json.dumps(result, indent=2) + chr(10)).encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


def variants(out):
    target = Target()
    native = target.body(START)
    base = (HERE / 'trigger.rs').read_text()
    for key, subs in VARIANTS.items():
        src = base
        for old, new in zip(subs[::2], subs[1::2]):
            require(src.count(old) == 1, key + ': ' + old)
            src = src.replace(old, new)
        _, body = build(out / key, src)
        m = shape(body, native, START)['registers_masked']
        print('(negative)', key, 'built', len(body), 'masked', m['equal_instructions'], '/', m['target_instructions'])
        shutil.rmtree(out / key, ignore_errors=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--variants', action='store_true')
    args = parser.parse_args()
    (variants if args.variants else audit)(args.out.resolve(), *(() if args.variants else (args.write,)))
