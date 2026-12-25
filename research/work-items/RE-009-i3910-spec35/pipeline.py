"""Follow one Rust CGU before ThinLTO, after ThinLTO and through instruction selection."""
from pathlib import Path
from hashlib import sha256
import re
import subprocess
import sys

from collect import CASES, FROM, SCAN

BIN = Path(subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'],
                                  text=True).strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin'


def read(tool, *args):
    return subprocess.check_output([BIN/tool, *args], text=True)


def function(ir, prefix):
    return next(block.split('\n}')[0] for block in ir.split('\ndefine ')[1:]
                if '@'+prefix+'17h' in block.splitlines()[0])


def shrink(text):
    select, = re.findall(r'  %(\d+) = select i1 %\d+, i1 %\d+, i1 false', text)
    line, = [s.strip() for s in text.splitlines() if s.startswith('  br i1 %'+select+',')]
    yes, no = re.findall(r'label %(\d+)', line)
    first = text.index('\n'+yes+':') < text.index('\n'+no+':')
    print(line, 'next', 'shrink' if first else 'return')
    return first


def inspect(folder):
    name = folder.name
    print('\n'+name)
    scope = ('no-opt.bc', 'bc', 'o.rcgu.thin-lto-after-import.bc', 'o.rcgu.thin-lto-after-pm.bc')
    for part in scope:
        path = folder / ('cgu27.'+part)
        ir = read('llvm-dis', path, '-o', '-')
        fun = function(ir, FROM)
        print(path.name, sha256(path.read_bytes()).hexdigest(), len(fun.splitlines()), 'lines')
        if part == 'no-opt.bc':
            primary = fun.split('@', 1)[1].split('(', 1)[0]
            print(primary)
            short = read('opt', '-discard-value-names', '-passes=function(dce)', '-S', path, '-o', '-')
            dead = function(short, FROM)
            print('DCE alone, lines', len(fun.splitlines()), '->', len(dead.splitlines()))
            for op in ('load ', 'getelementptr ', 'llvm.assume('):
                print(op.strip(), fun.count(op), '->', dead.count(op))
        else:
            if shrink(fun) != (name in ('dce', 'adce')):
                raise ValueError('unexpected successor')
    mir = read('llc', '-O2', '--relocation-model=pic', '-stop-after=finalize-isel', path, '-o', '-')
    machine, = [body.split('\n...')[0] for body in mir.split('\nname:') if primary in body.splitlines()[0]]
    test = next(i for i, line in enumerate(machine.splitlines()) if 'SETCCr' in line)
    trace = machine.splitlines()[test:test+12]
    print('finalize-isel')
    for line in trace:
        print(line)
        if 'JMP_1' in line:
            break
    if ('AND8rr' in '\n'.join(trace)) != (name in ('dce', 'adce')):
        raise ValueError('unexpected branch')
    # Check the 32-byte iterator lifetime in the same application.
    caller = folder / ('cgu10.'+scope[-1])
    fun = function(read('llvm-dis', caller, '-o', '-'), SCAN)
    slot, = re.findall(r'  (%\d+) = alloca \[32 x i8\]', fun)
    print(caller.name, sha256(caller.read_bytes()).hexdigest(), '32-byte alloca', slot)
    sites = [s for s in fun.splitlines() if 'llvm.lifetime.' in s and slot+')' in s]
    call, = [s for s in fun.splitlines() if FROM in s]
    if sites or slot+')' not in call:
        raise ValueError('changed projection lifetime')
    print('lifetime markers', len(sites), 'direct callee', call.split('@')[1].split('(')[0])


if __name__ == '__main__':
    out = Path(sys.argv[1])
    for case in sys.argv[2:] or CASES:
        inspect(out / case)
