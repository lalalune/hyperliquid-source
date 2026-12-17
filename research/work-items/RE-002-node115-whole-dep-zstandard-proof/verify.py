"""RE-002 #3929. Static RocksDB ingress and Zstandard section retention."""
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

PACKETS = Path(__file__).resolve().parent.parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVE = "f6cd47bcac27b3d0833ce7e07ad65aad29ce7a274d8ab8d94f9f1aee91736b29"
LO, HI = 0x620dd50, 0x62e5072


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def branch(code, start, site, dest):
    for addr, size, op, operand in Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(code, start):
        if addr == site:
            check(size == 5 and op in ('call', 'jmp') and operand == hex(dest),
                  'wrong branch')
            return op
    raise ValueError(f'no instruction at {site:x}')


def ingress(text, base, frames):
    sites, names, callers = {}, {}, set()
    for packet in ('source-link', 'text-tail'):
        folder = PACKETS / ('RE-002-node115-rocksdb-snappy-' + packet)
        report = json.loads((folder / 'linked-comparison.json').read_bytes())
        check(report['target_sha256'] == TARGET, 'caller target')
        source = (folder / 'linked-code.bin').read_bytes()
        before = len(sites)
        for row in report['records']:
            start, end = row['start'], row['end']
            for build in row['builds']:
                for off, kind, name, dest, addend in build['fields']:
                    if not name.startswith(('ZSTD_', 'ZDICT_')):
                        continue
                    check((kind, addend) == (4, -4), 'PLT32')
                    check(frames[start] == (end, row['fde']) and dest in frames, 'FDE')
                    code = text[start-base:end-base]
                    pos = row['offset']
                    check(source[pos:pos+len(code)] == code and sha(code) == row['sha256'],
                          'caller comparison')
                    site = start + off - 1
                    op = branch(code, start, site, dest)
                    check(names.setdefault(name, dest) == dest, 'conflicting symbol')
                    check(sites.setdefault(site, dest) == dest, 'conflicting edge')
                    callers.add(start)
                    print(f'{start:x} {site:x} {code[off-1:off+4].hex()} {op} {dest:x} {name}')
                    if name == 'ZSTD_decompress_usingDict':
                        bad = bytearray(code)
                        bad[off] ^= 1
                        try:
                            branch(bytes(bad), start, site, dest)
                        except ValueError as exc:
                            check(str(exc) == 'wrong branch', 'control')
                            print(f'rejected flipped rel32 at {site+1:x}')
                        else:
                            raise ValueError('accepted altered displacement')
        print(packet, len(sites)-before)
    # Independent byte sweep, restricted to outside sources and C FDE entries.
    hits = {}
    other = 0
    for match in re.finditer(b'[\xe8\xe9]', text[:-4]):
        i = match.start()
        site = base + i
        if LO <= site < HI:
            continue
        dest = site + 5 + struct.unpack_from('<i', text, i+1)[0]
        if LO <= dest < HI:
            if dest in frames:
                hits[site] = dest
            else:
                other += 1
    check(hits == sites and len(hits) == 75 and len(names) == 20, 'ingress disagreement')
    print('callers', len(callers), 'sites', len(hits), 'roots', len(names),
          'nonentry byte hits excluded', other)
    return names, Counter(hits.values())


def retention(archive, tmp, names, counts, frames):
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True)
    lld = Path(sysroot.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    layout = tmp / 'layout'

    def link(roots):
        subprocess.run([lld, '-flavor', 'gnu', '-pie', '--gc-sections',
                        '--unresolved-symbols=ignore-all', '-e', roots[0],
                        *['-u'+r for r in roots], archive, '-Map='+str(layout),
                        '-o', tmp / 'probe'], check=True)
        sections = {}
        for line in layout.read_text().splitlines():
            if ':(.text' in line:
                _, _, size, align, path = line.split(None, 4)
                key = path.split('libzstd.a(')[1]
                check(key not in sections, 'duplicate section')
                sections[key] = (int(size, 16), int(align))
        return sections

    roots = sorted(names)
    full = link(roots)
    cursor = LO
    placed = {}
    for key, (size, align) in full.items():
        cursor = (cursor + align - 1) // align * align
        placed[key] = cursor
        if cursor != HI-2418:
            check(frames[cursor][0] == cursor+size, 'section extent')
        cursor += size
    check(cursor == HI and len(full) == 486, 'interval')
    for root in roots:
        check([placed[k] for k in full if k.endswith(':(.text.'+root+')')] == [names[root]],
              'root placement '+root)

    def stats(keys):
        return len(keys), sum(full[k][0] for k in keys)

    solo = {r: set(link([r])) for r in roots}
    check(set.union(*solo.values()) == set(full), 'singleton union')
    required = []
    print('root sites solo_sections solo_bytes lost_sections lost_bytes')
    for r in roots:
        rest = [x for x in roots if x != r]
        remaining = set(link(rest))
        check(remaining == set.union(*(solo[x] for x in rest)), 'omission '+r)
        lost = full.keys() - remaining
        if lost:
            required.append(r)
        print(r, counts[names[r]], *stats(solo[r]), *stats(lost))
    print('indispensable', len(required), 'redundant individually', sorted(set(roots)-set(required)))
    reduced = link(required)
    print('required alone', *stats(reduced), 'full', *stats(full))
    check(len(required) == 12 and list(reduced.items()) == list(full.items()),
          'reduced layout changed')


def main():
    archive = Path(sys.argv[1]).resolve()
    check(sha(archive.read_bytes()) == ARCHIVE, 'archive')
    print('RE-002 #3929 node #115', TARGET, 'libzstd.a', ARCHIVE)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        check(sha(f.read()) == TARGET, 'target')
        section = ELFFile(f).get_section_by_name('.text')
        text, base = section.data(), section['sh_addr']
    with open('work/index/node-115-fde.tsv') as f:
        frames = {int(r['start_va'], 16): (int(r['end_va'], 16), int(r['fde_va'], 16))
                  for r in csv.DictReader(f, delimiter='\t') if r['section'] == '.text'}
    check(sha(text[LO-base:HI-base]) ==
          'c840ef422a669a42247fe3e94e3e6d8d057539684b38c8098049583b26de6905', 'text')
    names, counts = ingress(text, base, frames)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        retention(archive, Path(tmp), names, counts, frames)


if __name__ == '__main__':
    main()
