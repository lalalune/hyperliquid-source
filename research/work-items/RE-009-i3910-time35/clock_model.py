"""Shared ELF material for the #115 clock comparison. Reads data only."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import os
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get('TIME35_REPO', HERE.parents[2])).resolve()
WORK = ROOT/'research/work-items'
sys.path.insert(0, str(ROOT/'tools'))
import unwind_compare_115 as uc

require = uc.require
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOTS = {'utc': (0x1629690, 261), 'timespec': (0x5c842e0, 201)}
HOLD = [(a, a+n) for a, n in ROOTS.values()]


def sha(b):
    return sha256(b).hexdigest()


def cleared(body, offsets):
    data = bytearray(body)
    prev = -4
    for k in offsets:
        require(prev+4 <= k <= len(body)-4, 'disordered or truncated field')
        data[k:k+4] = bytes(4)
        prev = k
    return bytes(data)


def word(body, off):
    return struct.unpack_from('<i', body, off)[0]


def operand(body, start, field):
    k = field['offset']
    return start + k + word(body, k) - field['addend']


def frame(image, addr):
    f = image.elf.frame(addr)
    return dict(cfa=sha(f['cfa']), cfa_hex=f['cfa'].hex(), cie=sha(f['cie']),
                personality=f['personality'],
                lsda=(sha(f['lsda']) if f['lsda'] is not None else None), calls=len(f['sites'] or ()), types=list(f['types'] or ()))


class Image:
    """ELF loader view of RELATIVE, dynamic imports and PLT stubs."""
    def __init__(self, raw, held=()):
        self.elf = uc.Image(raw, uc.TARGET_NAMES if held else None)
        self.held = held
        self.pointer = {}
        self.got = defaultdict(list)
        self.extern = defaultdict(list)
        self.plt = {}
        symbols = [s for s, _, _ in self.elf._symtab('.dynsym', '.dynstr')]
        for addr, info, add in self.relocations('.rela.dyn'):
            kind, symbol = info & 0xffffffff, info >> 32
            if kind == 8:
                self.pointer[addr] = add
                if self.contains('.got', addr, 8):
                    self.got[add].append(addr)
            elif kind in (1, 6) and self.contains('.got', addr, 8):
                self.extern[symbols[symbol]].append(addr)
        for idx, (slot, info, _) in enumerate(self.relocations('.rela.plt')):
            va = self.elf.secs['.plt']['address'] + 16 * (idx + 1)
            require(info & 0xffffffff == 7, 'expected JUMP_SLOT')
            stub = self.read('.plt', va, 6)
            require(stub[:2] == b'\xff\x25' and va+6+word(stub, 2) == slot, 'PLT jump')
            name = symbols[info >> 32]
            require(name not in self.plt, 'duplicate PLT symbol')
            self.plt[name] = va

    def relocations(self, section):
        s = self.elf.secs[section]
        require(s['size'] % 24 == 0, 'RELA size')
        for k in range(s['offset'], s['offset']+s['size'], 24):
            yield struct.unpack_from('<QQq', self.elf.data, k)

    def contains(self, section, addr, n):
        s = self.elf.secs[section]
        return s['address'] <= addr and addr+n <= s['address']+s['size']

    def read(self, section, addr, n):
        require(self.contains(section, addr, n), f'{section} range')
        require(not any(addr < b and a < addr+n for a,b in self.held), 'withheld access')
        s = self.elf.secs[section]
        k = s['offset'] + addr - s['address']
        return self.elf.data[k:k+n]

    def hits(self, section, fragment):
        require(section in ('.rodata', '.data.rel.ro') and bool(fragment), 'constant search')
        s = self.elf.secs[section]
        data = self.read(section, s['address'], s['size'])
        pos = 0
        while (at := data.find(fragment, pos)) != -1:
            yield s['address'] + at
            pos = at+1


def only(values, reason):
    found = list(values)
    require(len(found) == 1, f'{reason} has {len(found)} candidates')
    return found[0]
