"""RE-010 #3919. Direct-call and helper comparison shared by the JSON reader packets."""
import hashlib
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path[:0] = ['tools', 'research/work-items/RE-008-alt-state-decoders']
import census
import unwind_compare_115 as unwind

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
require = unwind.require
GOT = {'parse_str': 0x64e08f8, '_rjem_sdallocx': 0x64df4a0,
       'panic_const_add_overflow': 0x64df520, 'panic_const_sub_overflow': 0x64df848,
       'panic_in_cleanup': 0x64df4c0}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def symbol(obj, s):
    return (s.name or obj.sections[s['st_shndx']].name).removeprefix('.text.')


def calls(t, a, size):
    require(t.fde[a] == a+size, 'FDE')
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(t.read(a, size), a))
    require(ins[-1][0]+ins[-1][1] == a+size, 'short disassembly')
    return [(pc, int(arg, 16)) for pc, n, op, arg in ins if n == 5 and op == 'call']


def helpers(paths, root, links, t):
    # Only definitions with the actual referenced symbol qualify as candidates.
    found = {}
    for path in paths:
        if path != root[0]:
            raw = path.read_bytes()
            if not any(name.encode() in raw for name in links.keys()-found.keys()):
                continue
            obj = census.Obj(path)
        else:
            obj = root[1]
        for fn in obj.funcs:
            name, b, rel = fn[:3]
            if name not in links:
                continue
            a = links[name]
            n = t.fde[a]-a
            target = t.read(a, n)
            status = 'extent'
            if len(b) == n:
                mask = {x+i for x, k, _, add in rel if k in (2, 4, 9) and add == -4 for i in range(4)}
                status = 'fixed' if all(x == y or i in mask for i, (x, y) in enumerate(zip(b, target))) else 'code'
            row = dict(address=a, status=status, source_size=len(b), target_size=n, source_sha256=sha(b))
            require(found.setdefault(name, row) == row, 'ambiguous definition')
    for name, a in links.items():
        found.setdefault(name, dict(address=a, status='no definition', target_size=t.fde[a]-a))
    return dict(sorted(found.items()))
