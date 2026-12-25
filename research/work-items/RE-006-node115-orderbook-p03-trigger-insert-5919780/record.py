"""Static comparison of the node 115 waiting-trigger insertion pair 0x5919780..0x5919fbd and 0x5919fc0..0x591a7fd (partial).

insert.rs is built with rustc 1.95.0, edition 2024, opt-level 3, overflow checks, PIC staticlib, ThinLTO and
4 codegen units (--cgu changes the last). The post-LTO STT_FUNC insert_600 and insert_234 are read from the object.
Nothing built or captured is run. Relocated fields stay as the compiler wrote them, so raw equality counts them as
differences. Listings replace rip displacements before branch targets, so GOT calls compare equal as text.
"""
import argparse
import difflib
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
TARGETS = [('insert_600', 0x5919780, 2109), ('insert_234', 0x5919FC0, 2109)]
REG = re.compile(r'\b(r[a-d]x|e[a-d]x|r[sd]i|e[sd]i|rbp|ebp|r\d+[dwb]?|sil|dil|[a-d]l|bpl)\b')
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
FLAGS = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
VARIANTS = {
    'asset-range-match': [('if market < 10_000 { market as u32 } else if market < 99_900_000 { (market + 100_000) as u32 } else { u32::MAX }',
                           'match market { 0..=9_999 => market as u32, 10_000..=99_899_999 => (market + 100_000) as u32, _ => u32::MAX }')],
    'asset-try-from': [('if market < 10_000 { market as u32 } else if market < 99_900_000 { (market + 100_000) as u32 } else { u32::MAX }',
                        'if market < 10_000 { market as u32 } else { u32::try_from(market + 100_000).ok().filter(|&a| a < 100_000_000).unwrap_or(u32::MAX) }')],
    'count-ge-10': [('if n > 9 {', 'if n >= 10 {')],
    'caps-read-after-lookup': [('    let total = ex.total;\n    let limit = ex.limit;\n', ''), ('if total >= limit {', 'if ex.total >= ex.limit {')],
}


def listing(body, base, mode):
    rows = []
    for i in MD.disasm(body, base):
        o = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip', i.op_str)
        if i.mnemonic == 'call' or i.mnemonic.startswith('j'):
            o = re.sub(r'0x[0-9a-f]+', 'L', o)
        if mode != 'operands_exact':
            o = REG.sub('R', o)
        if mode == 'registers_and_stack_masked':
            o = re.sub(r'\[rsp( \+ 0x[0-9a-f]+)?\]', '[rsp+S]', o)
        rows.append(i.mnemonic + ' ' + o)
    return rows


def shape(body, native, start):
    out = {}
    for mode in ('operands_exact', 'registers_masked', 'registers_and_stack_masked'):
        a, b = listing(native, start, mode), listing(body, 0, mode)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        out[mode] = dict(target_instructions=len(a), built_instructions=len(b),
                         equal_instructions=sum(x.size for x in sm.get_matching_blocks()))
    return out


def frame(body):
    i = [x for x in MD.disasm(body[:32], 0) if x.mnemonic == 'sub' and x.op_str.startswith('rsp')]
    return i[0].op_str.split(', ')[1] if i else None


def build(tmp, source, cgu=4):
    ver = subprocess.run(FLAGS[:2] + ['--version'], capture_output=True, text=True, check=True).stdout.strip()
    require(ver == TOOLCHAIN, ver)
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    (tmp / 'insert.rs').write_text(source)
    r = subprocess.run(FLAGS + ['--crate-type', 'staticlib', '-Crelocation-model=pic', '-Clto=thin',
                                '-Ccodegen-units=%d' % cgu, '-Csave-temps', 'insert.rs'], capture_output=True, text=True, cwd=tmp)
    if r.returncode:
        raise SystemExit(r.stderr[-4000:])
    found = {}
    for p in sorted(tmp.glob('insert.insert.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s.name in dict((n, 0) for n, _, _ in TARGETS) and s['st_size']:
                data = elf.get_section(s['st_shndx']).data()
                require(s.name not in found, 'duplicate ' + s.name)
                found[s.name] = data[s['st_value']:s['st_value'] + s['st_size']]
    require(sorted(found) == sorted(n for n, _, _ in TARGETS), 'bodies: %s' % sorted(found))
    return found


def summary(name, body, native, start):
    cmp = shape(body, native, start)
    return '%s built %d frame %s masked %d stack-masked %d / %d' % (
        name, len(body), frame(body), cmp['registers_masked']['equal_instructions'],
        cmp['registers_and_stack_masked']['equal_instructions'], cmp['registers_masked']['target_instructions'])


def audit(out, write, variants):
    target = Target()
    print('node 115', sha(target.data))
    source = (HERE / 'insert.rs').read_text()
    natives = {n: target.body(a) for n, a, _ in TARGETS}
    for n, a, size in TARGETS:
        require(len(natives[n]) == size, 'target size %x' % a)
    if variants:
        for cgu in (1, 2, 3, 5, 16):
            found = build(out, source, cgu)
            print('(negative) codegen-units=%d' % cgu, '|', ' | '.join(summary(n, found[n], natives[n], a) for n, a, _ in TARGETS))
        for key, edits in VARIANTS.items():
            s = source
            for old, new in edits:
                require(old in s, key)
                s = s.replace(old, new)
            found = build(out, s)
            print('(negative) %s' % key, '|', ' | '.join(summary(n, found[n], natives[n], a) for n, a, _ in TARGETS))
        return
    found = build(out, source)
    blob, records = b'', []
    for name, start, size in TARGETS:
        body, native = found[name], natives[name]
        cmp = shape(body, native, start)
        raw = sum(x == y for x, y in zip(body, native))
        print(hex(start), 'target', len(native), 'frame', frame(native), '| built', len(body), 'frame', frame(body), 'raw', raw,
              sha(body), json.dumps(cmp, sort_keys=True))
        records.append(dict(start=start, end=start + size, target_body_sha256=sha(native), symbol=name, raw_equal_bytes=raw,
                            source_offset=len(blob), source_length=len(body), source_body_sha256=sha(body),
                            comparison_mode='extent-mismatch', target_frame=frame(native), built_frame=frame(body),
                            instruction_alignment=cmp))
        blob += body
    result = dict(target_sha256=sha(target.data), toolchain=TOOLCHAIN, records=records)
    for fname, data in (('bodies.bin', blob), ('compiled.json', (json.dumps(result, indent=2) + chr(10)).encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--variants', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write, args.variants)
