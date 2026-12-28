#!/usr/bin/env python3
"""RE-001: compare the L1 transaction hash with node #115.

  check.py --build DIR   build harness/ into the fresh directory DIR, write bodies.bin and windows.json
  check.py --rebuild DIR build again into DIR and require the committed bodies and relocations
  check.py               verify the committed bodies, extents and every relocation destination
"""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MATCHED = [(0x421dc00, 'a421dc00')]
# Every relocated field in order: (part of the compiled callee name, target function or GOT import).
CALLS = [('AbiEncode', 0x44e6af0), ('Hasher$GT$6update', 0x5cda910), ('memcpy', 'memcpy'),
         ('Hasher$GT$8finalize', 0x5cdad40), ('_rjem_sdallocx', 0x635de30), ('rmp_keccak', 0x38d3100),
         ('memcpy', 'memcpy'), ('memcpy', 'memcpy'), ('memcpy', 'memcpy'), ('_rjem_sdallocx', 0x635de30),
         ('_Unwind_Resume', 0x63f0a50)]
FLAGS = '-C save-temps'
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · The hash each L1 transaction gets: 0x421dc00', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'ELF VAs, exclusive ends. Question: what does the function that 126 direct call sites', 'use to build a 32-byte event id compute? RE-010-node115-vault-create-ledger-event had', 'left it as an opaque call.', '', '## Result', '', '| FDE | Bytes | Raw equal | Relocated | Outside fields | Status |', '| --- | ---: | ---: | ---: | ---: | --- |', '| [0x421dc00,0x421e171) | 1,393 | 1,350 | 44 | 1,349/1,349 | matched |', '', '[harness](harness/) is Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO,', 'default codegen units. [check.py](check.py) compares the complete FDE and requires each', 'of the 11 relocated fields to reach the expected function or import, through the GOT', 'where the field is a GOT slot. Changing one unmasked byte must fail.', '[offline.log](offline.log) has two builds with identical bodies.', '', 'The callees are registered elsewhere and are not credited here. In this build the ABI', 'encoder 0x44e6af0 and `Keccak::update` / `finalize` (0x5cda910, 0x5cdad40) are equal', 'outside their fields. **Not equal:** the MessagePack hash 0x38d3100, 514 B here against', '517 B; RE-001-i3914-utils-rmp-hash matches that body. For its field only the name and', 'address are checked here.', '', '## Observations', '', '* Arguments: result, a chain byte, three u64 values by value. The first is compared with', '  the thresholds below, so it orders transactions like a block height.', '* The base hash depends on the chain byte and the first value:', '', '| Chain byte | First value | Base hash |', '| --- | --- | --- |', '| 0, 1 | any | fast hash |', '| 2 | below 234,200,000 | keccak256 of the ABI encoding of the three values |', '| 2 | 234,200,000 to 419,854,900 | keccak256 of their MessagePack encoding |', '| 2 | above 419,854,900 | fast hash |', '| above 2 | up to 221,740,000 | keccak256 of the ABI encoding |', '| above 2 | 221,740,001 to 706,113,000 | keccak256 of the MessagePack encoding |', '| above 2 | above 706,113,000 | fast hash |', '', '* The fast hash is not cryptographic. It is four rustc-hash 2 values over the three', '  numbers with initial states 8, 88, 888 and 8888, each written big-endian.', '* From byte 10 on, the hash is then overwritten with the three values. Each is a length', '  byte followed by the big-endian digits without leading zeros. The third is left out if', '  it does not fit in the 32 bytes. The first two always fit.', '* MessagePack: 0x41d4eb0, below 0x38d3100, writes an array of length 3 and three u64.', '* Call sites: 118 of 126 pass zero as the third value and 6 pass a u64 read from offset', '  0x58 of an object. The first two are read from offsets 0x28 and 8 of a context.', '', '## Inferences', '', '* Names are ours. Height, index and sub-index fit the thresholds and the call sites.', '  Chain names fit the two sets of thresholds; the binary does not name them here.', '* rustc-hash before 2.1.1: the final rotation is 20 bits. Later 2.x releases rotate by 26.', '* Writing the digits needs a helper that returns the rest of the slice and an indexed', '  loop. An iterator form (`take_while`, `position`) gives 1,199 B in place of 1,393.', '* The two threshold tests are separate matches, and only the chain 2 arm of the first one', '  leaves early. Other spellings of the same tests change one comparison or the block order.', '* tiny-keccak needs its default codegen units; with 3 the two hasher calls differ.', '', '## Unknowns', '', 'Real type and method names, what the third value counts, why the hashes were replaced', 'above the last thresholds, and unwind data, which is not compared.', '', '## Replay', '', 'From the repository root, with fresh directories. Static comparison only; no built', 'program or node is run. Needs Python 3.12 and pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-l1-tx-hash-421dc00/check.py', 'python3 -B research/work-items/RE-001-l1-tx-hash-421dc00/check.py --rebuild work/tx-hash', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

class Target:
    def __init__(self):
        self.data = NODE.read_bytes()
        assert sha(self.data) == NODE_SHA, 'target SHA-256'
        self.elf = ELFFile(io.BytesIO(self.data))
        self.segs = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in self.elf.iter_segments('PT_LOAD')]
        self.ends = {f['start']: f['end'] for f in fde_extents(self.data)[1] if f['section'] == '.text'}
        self.dyn = {}
        table = self.elf.get_section_by_name('.rela.dyn')
        names = self.elf.get_section(table['sh_link'])
        for r in table.iter_relocations():
            sym = r['r_info_sym']
            self.dyn[r['r_offset']] = names.get_symbol(sym).name if sym else r['r_addend']

    def at(self, va, n):
        off = next(o + va - v for v, z, o in self.segs if v <= va and va + n <= v + z)
        return self.data[off:off + n]


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}
        self.funcs = {(s['st_shndx'], s['st_value']): s for s in self.syms.iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC'}

    def name(self, r):
        sym = self.syms.get_symbol(r['r_info_sym'])
        if sym['st_shndx'] == 'SHN_UNDEF' or sym['st_info']['type'] == 'STT_FUNC':
            return sym.name
        return self.funcs[sym['st_shndx'], sym['st_value'] + r['r_addend'] + 4].name

    def body(self, sym):
        index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
        rows = sorted(((r['r_offset'] - lo, r) for r in self.relas.get(index, []) if lo <= r['r_offset'] < lo + size),
                      key=lambda x: x[0])
        return self.elf.get_section(index).data()[lo:lo + size], rows


def functions(deps):
    """Every defined function of the post-ThinLTO probe objects."""
    out = {}
    for path in sorted(deps.glob('hl_tx_hash-*.o')):
        if path.open('rb').read(4) == b'\x7fELF':
            f = Object(path)
            # Merged functions have several names at one address, so go through all symbols.
            out.update({s.name: (f, s) for s in f.syms.iter_symbols()
                        if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF'})
    return out


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=FLAGS,
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline',
                    '--locked', '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    defined = functions(directory / 'release/deps')
    found = {}
    for start, part in MATCHED:
        name, = [n for n in defined if part in n]
        body, rows = defined[name][0].body(defined[name][1])
        relocations = [{'offset': at, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
                        'to': defined[name][0].name(r)} for at, r in rows]
        found[start] = (name, body, relocations)
    return found, defined


def callees(target, defined):
    """Report the compiled callees against the target functions the calls reach. None is credited here."""
    for part, at in CALLS:
        if not isinstance(at, int) or part.startswith('_'):
            continue
        name, = [n for n in defined if part in n]
        body, rows = defined[name][0].body(defined[name][1])
        want = target.at(at, target.ends[at] - at)
        rows = [{'offset': o, 'kind': x['r_info_type'], 'addend': x['r_addend'], 'width': 4} for o, x in rows]
        same = len(body) == len(want) and compare(body, want, rows)['relocation_qualified']
        print(f"callee {at:#x} compiled {len(body)} B target {len(want)} B: "
              f"{'equal outside fields' if same else 'differs'}")
        assert same or part == 'rmp_keccak', name


def destinations(target, start, body, rows):
    """Every relocated field must lead to the function named at that place."""
    assert len(rows) == len(CALLS)
    for r, (name, want) in zip(rows, CALLS):
        va = start + r['offset']
        reached = va + 4 + struct.unpack('<i', target.at(va, 4))[0]
        if r['kind'] == 9:  # GOTPCREL: follow the slot
            reached = target.dyn[reached]
        assert r['addend'] == -4 and name in r['to'] and reached == want, (hex(va), r['to'], reached)


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
    for w in doc['windows']:
        start, end = w['start'], w['end']
        assert target.ends[start] == end, 'extent is not a complete FDE'
        at = w['source']['offset']
        body = bodies[at:at + end - start]
        want = target.at(start, end - start)
        assert sha(body) == w['source']['body_sha256'] and sha(want) == w['target_body_sha256']
        r = compare(body, want, w['relocations'])
        assert r['relocation_qualified'], hex(start)
        destinations(target, start, body, w['relocations'])
        bad = bytearray(body)
        bad[next(i for i in range(len(bad)) if not any(x['offset'] <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
        assert not compare(bytes(bad), want, w['relocations'])['relocation_qualified'], 'corruption control'
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found, defined = build(Path(sys.argv[2]))
        callees(target, defined)
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _ in MATCHED:
                symbol, body, relocations = found[start]
                rows.append({'start': start, 'end': target.ends[start], 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, target.ends[start] - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            path.write_text(json.dumps({'target_sha256': NODE_SHA, 'windows': rows}, indent=1) + '\n')
        for w in json.loads(path.read_text())['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'] and relocations == w['relocations'], 'rebuild differs'
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
