#!/usr/bin/env python3
"""Arrays of Serde field and variant names in node #115, and the functions that pass them on.

Without arguments: replay sites.tsv and arrays.tsv against the target (no disassembler needed).
--scan decodes every .text unwind range with Capstone, requires the same result and, with
--write, stores it. The target is read as data and never run.
"""
import argparse
import collections
import multiprocessing
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership as own  # noqa: E402

NAME = re.compile(rb'[A-Za-z_][A-Za-z0-9_]*')
# A slice is passed as pointer and length in two neighbouring argument registers.
PAIR = {'rdi': 'esi', 'rsi': 'edx', 'rdx': 'ecx', 'rcx': 'r8d', 'r8': 'r9d'}
WIDE = {'esi': 'rsi', 'edx': 'rdx', 'ecx': 'rcx', 'r8d': 'r8', 'r9d': 'r9'}
NUMBER = {'rdi': 7, 'rsi': 6, 'rdx': 2, 'rcx': 1, 'r8': 8, 'esi': 6, 'edx': 2, 'ecx': 1, 'r8d': 8, 'r9d': 9}
IMMEDIATE = re.compile(r'^\w+, (0x[0-9a-f]+|\d+)$')
REACH = 12
SITES = 'function\tend\tlea\tmov\tarray\tcount'
ARRAYS = 'array\tcount\tfunctions\tnames'


def entry(image, address):
    """The name at one 16-byte {pointer, length} entry, or None."""
    text = image.relative.get(address)
    if text is None or address + 8 in image.relative or not image.within(address, '.data.rel.ro') \
            or not image.within(text, '.rodata'):
        return None
    size, = struct.unpack_from('<Q', image.data, image.offset(address) + 8)
    at = image.offset(text)
    raw = image.data[at:at + size] if 1 <= size <= 80 else b''
    return raw.decode() if NAME.fullmatch(raw) else None


def length(instructions, i, register):
    """(address, value) of the constant in the paired register when the array is passed."""
    want = PAIR[register]
    for step in (1, -1):
        for j in range(i + step, i + step * (REACH + 1), step):
            if not 0 <= j < len(instructions):
                break
            address, _, name, operands = instructions[j]
            if name in ('call', 'ret') or name[0] == 'j':
                break
            target = operands.split(',')[0]
            if name in ('cmp', 'test'):
                continue
            if target in (want, WIDE[want]):
                value = IMMEDIATE.match(operands) if name == 'mov' else None
                if value:
                    return address, int(value[1], 0)
                break
            if step == 1 and target == register:
                break
    return None


def scan(chunk):
    import capstone
    engine, image, sites = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), own._image, []
    for start, end in chunk:
        at = image.offset(start)
        instructions = list(engine.disasm_lite(image.data[at:at + end - start], start))
        for i, (address, size, name, operands) in enumerate(instructions):
            register = operands.split(',')[0]
            place = own.RIP.search(operands) if name == 'lea' and register in PAIR else None
            if not place:
                continue
            array = address + size + int(place[2], 0) * (1 if place[1] == '+' else -1)
            found = length(instructions, i, register) if entry(image, array) else None
            if found and 1 <= found[1] <= 400:
                sites.append((start, end, address, found[0], array, found[1]))
    return sites


def names(image, array, count):
    return [entry(image, array + 16 * i) for i in range(count)]


def check(image, fdes, sites, arrays):
    """Recheck each record from the bytes of its two instructions and the relocated entries."""
    counts, users, previous = {}, collections.defaultdict(set), None
    for site in sites:
        start, end, lea, mov, array, count = site
        own_require(previous is None or previous < site, 'sites are not in order')
        previous = site
        own_require(fdes.get(start) == end, f'{start:#x} is not a whole function')
        own_require(start <= lea < end and start <= mov < end, f'{lea:#x} is outside its function')
        at = image.offset(lea)
        rex, code, mode, offset = struct.unpack_from('<BBBi', image.data, at)
        register = (mode >> 3 & 7) + (rex & 4) * 2
        own_require(rex in (0x48, 0x4c) and code == 0x8d and mode & 0xc7 == 5 and lea + 7 + offset == array,
                    f'{lea:#x} does not load {array:#x}')
        at = image.offset(mov)
        high = image.data[at] == 0x41
        code, value = struct.unpack_from('<BI', image.data, at + high)
        own_require(code & 0xf8 == 0xb8 and value == count, f'{mov:#x} does not load {count}')
        own_require((register, (code & 7) + 8 * high) in
                    {(NUMBER[a], NUMBER[b]) for a, b in PAIR.items()}, f'{mov:#x} is not the paired register')
        own_require(counts.setdefault(array, count) == count, f'{array:#x} has two lengths')
        users[array].add(start)
    starts = sorted(counts)
    for array, following in zip(starts, starts[1:]):
        own_require(array + 16 * counts[array] <= following, f'{array:#x} runs into {following:#x}')
    actual = [(a, counts[a], len(users[a]), names(image, a, counts[a])) for a in starts]
    own_require(all(None not in row[3] for row in actual), 'an entry is not a name')
    own_require(actual == arrays, 'arrays differ')
    return len(users_of(users)), len(sites), len(arrays), len({tuple(row[3]) for row in arrays})


def users_of(users):
    return set().union(*users.values())


def own_require(condition, message):
    if not condition:
        raise ValueError(message)


def summarize(image, sites):
    users, counts = collections.defaultdict(set), {}
    for start, _, _, _, array, count in sites:
        users[array].add(start)
        if counts.setdefault(array, count) != count:
            raise ValueError('inconsistent array length')
    return [(a, counts[a], len(users[a]), names(image, a, counts[a])) for a in sorted(counts)]


def render(sites, arrays):
    left = [f'{s:#x}\t{e:#x}\t{lea:#x}\t{mov:#x}\t{a:#x}\t{n}' for s, e, lea, mov, a, n in sites]
    right = [f'{a:#x}\t{n}\t{u}\t{",".join(x)}' for a, n, u, x in arrays]
    return '\n'.join([SITES, *left, '']), '\n'.join([ARRAYS, *right, ''])


def load():
    sites, arrays = ((HERE / f).read_text().splitlines() for f in ('sites.tsv', 'arrays.tsv'))
    own_require(sites[0] == SITES and arrays[0] == ARRAYS, 'header')
    return ([tuple(int(x, 0) for x in line.split('\t')) for line in sites[1:]],
            [(int(a, 0), int(n), int(u), x.split(',')) for a, n, u, x in (r.split('\t') for r in arrays[1:])])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--scan', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = own._image = own.Image(own.TARGET.read_bytes())
    fdes = own.load_fdes(image.data)
    if args.scan:
        chunks = [fdes[i:i + 400] for i in range(0, len(fdes), 400)]
        with multiprocessing.get_context('fork').Pool() as pool:
            sites = sorted(site for part in pool.imap(scan, chunks) for site in part)
        texts = render(sites, summarize(image, sites))
        for name, text in zip(('sites.tsv', 'arrays.tsv'), texts):
            if args.write:
                (HERE / name).write_text(text)
            own_require((HERE / name).read_text() == text, f'{name} differs from the scan')
    totals = check(image, dict(fdes), *load())
    print('functions {}, sites {}, arrays {}, distinct lists {}'.format(*totals))


if __name__ == '__main__':
    main()
