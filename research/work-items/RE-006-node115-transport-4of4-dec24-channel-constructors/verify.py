#!/usr/bin/env python3
"""Eleven metered channel constructors of node #115 without compiler flags: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record,
exception table and direct branches. The builds use the unmodified Tokio 1.53.1. --rebuild also builds the same program
without its one boxed zero-sized closure and requires the difference that without.json records. Nothing is linked or run.
"""
import difflib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

require, uc, ROOT = closure.require, closure.uc, closure.ROOT
VENDOR = ROOT / 'src/net-utils/vendor'
FIXED = (0x2cee240, 0x2cee450, 0x2cee660, 0x2cee870, 0x2ceea80, 0x2ceec90, 0x2ceeea0)
WINDOWS = dict.fromkeys((*FIXED, 0x2cef0b0, 0x2cef2c0, 0x2cef4d0, 0x2cef6e0), 'channels')
WITHOUT = []


def build(out, env, boxed):
    """Tokio, the model crate and the program in two codegen units; returns the folder of the post-LTO objects."""
    out.mkdir(exist_ok=True)
    def rustc(name, source, *words, edition='2021'):
        closure.run(['rustc', '+1.95.0', f'--edition={edition}', '-Copt-level=3', '-Coverflow-checks=yes', '--cap-lints=allow',
                     '--target', closure.TRIPLE, '-L', str(out), '--out-dir', str(out), '--crate-name', name, *words, str(source)], env, out)
    cfg = ('--cfg', 'boxed') if boxed else ()
    rlib = ('--crate-type=rlib', '-Clinker-plugin-lto')
    rustc('pin_project_lite', VENDOR / 'pin-project-lite-0.2.19/src/lib.rs', *rlib, edition='2018')
    rustc('tokio', VENDOR / 'tokio-1.53.1/src/lib.rs', *rlib, '-Ccodegen-units=3', '--cfg', 'feature="sync"',
          '--extern', f'pin_project_lite={out}/libpin_project_lite.rlib')
    rustc('heap', HERE / 'harness/heap.rs', *rlib, edition='2024')
    rustc('net', HERE / 'harness/net.rs', *rlib, *cfg, '-Ccodegen-units=1', '--extern', f'tokio={out}/libtokio.rlib', edition='2024')
    rustc('app', HERE / 'harness/app.rs', *cfg, '-Clto=thin', '-Csave-temps', '-Clinker=true', '-Ccodegen-units=2',
          '--extern', f'net={out}/libnet.rlib', '--extern', f'heap={out}/libheap.rlib', edition='2024')
    return out


RIP_DISP = re.compile(r'rip(?:\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+))?')


def text_of(code):
    """Instructions with rip-relative displacements and direct branch/call targets normalized.

    Registers, operand sizes and immediates stay in the text. Only the displacement of a
    rip-relative operand (`rip ± …` → `rip`) and the address of a direct call or jump
    (`call 0x…` / `je 0x…` → `call <target>` / `je <target>`) are masked.
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    engine, out = Cs(CS_ARCH_X86, CS_MODE_64), []
    engine.detail = True
    for i in engine.disasm(bytes(code), 0):
        text = f'{i.mnemonic} {i.op_str}'.strip()
        if any(o.type == 3 and i.reg_name(o.mem.base) == 'rip' for o in i.operands):
            text = RIP_DISP.sub('rip', text)
        elif (i.group(1) or i.group(2)) and any(o.type == 2 for o in i.operands):
            text = f'{i.mnemonic} <target>'
        out.append(text)
    return out


def difference_without(folder, target):
    """For each constructor the moved instructions of the build with the unmodified Tokio, by the size of its block."""
    ours = {}
    for path in sorted(p for p in folder.glob('app.app*.o') if 'no-opt' not in p.name):
        obj = uc.Object(path.read_bytes())
        for names, sec, offset, size in obj.functions():
            if any('3net5fixed' in n or '3net4pair' in n for n in names):
                ours.setdefault(size, []).append(text_of(obj.body(sec, offset, size)[0]))
    out = {}
    for start in WINDOWS:
        size = target.fdes[start]['end'] - start
        want = text_of(target.body(start, size))
        rows = [[line for line in difflib.ndiff(want, have) if line[0] in '+-'] for have in ours.get(size, ())]
        require(rows, f'{start:#x}: the build without the closure has no constructor of {size} bytes')
        out[hex(start)] = min(rows, key=lambda r: (len(r), r))
    return out


def channels(out, env):
    WITHOUT.append(difference_without(build(out / 'without', env, False), uc.load_target()))
    return [build(out / 'boxed', env, True)]


def check_without(rows):
    """Without the boxed closure the failure path of the block moves, and nothing else."""
    require(set(rows) == {hex(s) for s in WINDOWS}, 'without.json: windows')
    for start, lines in rows.items():
        gone, new = ([line[2:] for line in lines if line[0] == sign] for sign in '-+')
        require(len(gone) == 3 and gone == new and gone[0] == 'mov edi, 8' and gone[1].startswith('mov esi, ') and
                gone[2] == 'call qword ptr [rip]', f'{start}: another difference than the moved failure path')


def main():
    code = closure.main(HERE, 'transport', WINDOWS, {'channels': channels})
    path = HERE / 'without.json'
    if WITHOUT:
        require(all(s == WITHOUT[0] for s in WITHOUT), 'the two builds without the closure differ')
        if '--write' in sys.argv:
            path.write_text(json.dumps(WITHOUT[0], indent=1) + '\n')
        require(json.loads(path.read_text()) == WITHOUT[0], 'the build without the closure gives another difference')
        print('rebuilt difference equals without.json')
    rows = json.loads(path.read_text())
    check_without(rows)
    print(f'without the boxed closure, same layout: {len(rows)} constructors of the right size, each with 3 instructions in another place')
    if '--self-test' in sys.argv:
        first = next(iter(rows))
        for name, change in (('without: other instruction', {first: ['- nop', *rows[first][1:]]}), ('without: no difference', {first: []})):
            try:
                check_without({**rows, **change})
            except ValueError as error:
                print(f'control rejected: {name} ({error})')
            else:
                raise SystemExit(f'control accepted: {name}')
    return code


if __name__ == '__main__':
    sys.exit(main())
