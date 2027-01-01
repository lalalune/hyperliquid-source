#!/usr/bin/env python3
"""RE-001: compare the end of one bridge vote event with node #115.

  check.py --build DIR   build harness/ into the fresh directory DIR, write bodies.bin and windows.json
  check.py --rebuild DIR build again into DIR and require the committed bodies, relocations and callees
  check.py               verify the committed bodies, extents and every relocation destination
"""
import hashlib
import io
import json
import os
import re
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
# (#115 start, pattern of the compiled symbol)
MATCHED = [(0x53758a0, r'12finish_event')]
FLAGS = '-C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Bridge vote tracker, end of one event: 0x53758a0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'ELF VAs, exclusive ends. Question: what does the function that both `bridge2.rs` vote pruners', '(0x5afedf0 and 0x5aff7c0) call for each expired event do?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 25 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x53758a0,0x5375f9c) | 1,788 | 1,695 | 1,688/1,688 | matched |', '', '[harness](harness/) is independent Rust, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen', 'units, prefixed jemalloc. [check.py](check.py) compares the complete FDE, requires that each compiled name leads to', 'one #115 address and each address to one name, and that changing one unmasked byte fails.', '[offline.log](offline.log) has the rebuild.', '', 'Of the callees, 0x4d38b00, 0x57f96f0, 0x51dc470, 0x5242510, 0x53d9300 and 0x1680cab equal what the harness compiles,', 'outside fields. 0x4de0010, 0x5345700, 0x585b2c0, 0x5250060 and 0x5b75fb0 **differ** here: the harness inlines more', 'into them. All but 0x5b75fb0 have matches in other packets. No callee is credited here.', '', '## Observations', '', '* Arguments: result slot, tracker, 64-byte event key, reference to a reference to the validator set.', '* 0x4de0010 removes the key from the map at tracker+0x18. Absent (tag 2): the result is None.', '* The removed 72-byte record is an optional 32-byte key (tag 0 means present) and an `L1Map` from such keys to', '  64-byte rows. The users of a row are an `L1Map` of 20-byte keys at row+0x20.', '* If the key is present and has a row, its users are collected into a `BTreeSet` (0x5345700). That set is the result.', '* The record is then moved, and the same lookup and collection run a second time on the moved copy.', '* If the f64 at tracker+0x40 is not zero and the validator set is not empty, the validators outside the set are', '  collected into a vector (0x5b75fb0). `threshold >= 1.0 - missing / validators` picks between two ways to free it.', '  Nothing else uses the vector or the comparison.', '', '## Inferences', '', '* The second half is an inlined helper that takes the record by value and returns `Option<Vec<Address>>`, which the', '  node drops: one side frees through a test for "capacity 0 or the niche of None" (`cap * 2 == 0`), the other', '  through a plain capacity test.', '* Names are ours. "Agreed claim", "voters" and "threshold" follow from the use.', '', '## What the match depends on', '', 'Useful for other near misses.', '', '* Order of the stores of a 72-byte move (0x5375ad9): the instructions are the same, but their order follows the', '  LLVM lifetime markers around the memcpy. With a marker for another temporary between the move and the next load the', '  first store comes last. The target has none there, so the key is read before the temporary for the set exists:', '  two `let ... else`, not one helper that does both.', '* `votes.agreed.as_ref().ok()` gives `test byte, 1`. A `match` on the field gives `cmp qword, 1`.', '* `iter().cloned().filter(..)`, not `filter(..).cloned()`, fixes two registers.', '* `then_some` keeps the vector in one slot. `if .. {Some(v)} else {None}` copies it.', '* Called through a pointer. As a private function with direct callers its reference arguments are promoted.', '* Users of `BTreeSet<Address>` by value elsewhere (build device) decide that its drop is inlined.', '', '## Limits', '', 'Unwind data is not compared. Field order is fixed with repr(C) in the harness. The 32 bytes before the user map in a', 'row, tracker+0..0x18 and tracker+0x38 are not read here.', '', '## Replay', '', 'From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs', 'pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-bridge-vote-finish-53758a0/check.py', 'python3 -B research/work-items/RE-001-bridge-vote-finish-53758a0/check.py --rebuild work/bv', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['044e6fd4785a38088b01e31c70d3786d5dc793d64eb6cf3c6852e8b17d1ccfcc  README.md', 'd9e63ee75e7fc1f17cac623eed96a71a20745bb419c64b027e78cb1aba9fb149  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '0b5d457154a7e5093fd56009b4a741cc0c9ac36f98f75a9e33ee704462d813e9  harness/Cargo.lock', '278e8540d9c59185bb59158a22f7ff99350eb272f6336301518598b2e66e65d1  harness/Cargo.toml', '08c2fdd9002118935e2c5d2fb822acc7b004279d25055b510f149fb497d23367  harness/src/lib.rs', '0deff1571e98c047706e2485945c57151ca544ef23e4afa1d78499bce036a5a9  harness/src/main.rs', 'c80726bc116e709e1f1e1c70d3aa91cf72f002a1a2892be7b13ccb0023da90eb  offline.log', 'eda43807a73b97d7248defd44e38700be3086e0048b584c76901321176d8b06c  windows.json']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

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

    def reached(self, start, row):
        """Address the field leads to; an import name when it is a GOT slot of one."""
        va = start + row['offset']
        end = va + 4 + struct.unpack('<i', self.at(va, 4))[0]
        if row['kind'] in (9, 41, 42):
            end = self.dyn[end]
        return end if isinstance(end, str) else hex(end)


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}
        self.places = {}
        for s in self.syms.iter_symbols():
            if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE') and s.name:
                self.places.setdefault((s['st_shndx'], s['st_value']), s)

    def rows(self, index, lo, size):
        return sorted((r for r in self.relas.get(index, []) if lo <= r['r_offset'] < lo + size),
                      key=lambda r: r['r_offset'])

    def symbol(self, r):
        """(name, place) a relocation leads to; unnamed constants are called by their section."""
        sym = self.syms.get_symbol(r['r_info_sym'])
        if sym['st_info']['type'] != 'STT_SECTION':
            return sym.name, sym
        index, at = sym['st_shndx'], sym['st_value'] + r['r_addend'] + (4 if r['r_info_type'] in (2, 4, 9) else 0)
        if (index, at) in self.places:
            return self.places[index, at].name, self.places[index, at]
        section = self.elf.get_section(index)
        return f'{section.name}+{at:#x}', {'st_shndx': index, 'st_value': at, 'st_size': section['sh_size'] - at,
                                           'st_info': {'type': 'STT_OBJECT'}}

    def body(self, sym):
        index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
        return self.elf.get_section(index).data()[lo:lo + size], self.rows(index, lo, size)


def functions(deps):
    """Every defined function and constant of the post-ThinLTO probe objects."""
    out = {}
    for path in sorted(deps.glob('*.o')):
        if path.open('rb').read(4) == b'\x7fELF':
            f = Object(path)
            if f.syms is None:
                continue
            for s in f.syms.iter_symbols():
                if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT') and s['st_shndx'] != 'SHN_UNDEF':
                    out.setdefault(s.name, (f, s))
            for index, rows in f.relas.items():
                if f.elf.get_section(index).name.startswith('.text'):
                    for r in rows:
                        name, s = f.symbol(r)
                        if s['st_shndx'] != 'SHN_UNDEF' and name.startswith(('.rodata', '.data')):
                            out.setdefault(name, (f, s))
    return out


def fields(f, rows, lo):
    return [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
             'to': f.symbol(r)[0]} for r in rows]


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=FLAGS,
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q',
                    '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    defined = functions(directory / 'release/deps')
    found = {}
    for start, pattern in MATCHED:
        name, = [n for n in defined if re.search(pattern, n)]
        f, sym = defined[name]
        body, rows = f.body(sym)
        found[start] = (name, body, fields(f, rows, sym['st_value']))
    return found, defined


def callees(target, defined, doc):
    """Compare every compiled callee and constant with the #115 item its call reaches. None is credited."""
    out = {}
    for w in doc:
        for row in w['relocations']:
            name, at = row['to'], row['reached']
            if name in out or name not in defined or not at.startswith('0x'):
                continue
            f, sym = defined[name]
            body, rows = f.body(sym)
            at = int(at, 16)
            if sym['st_info']['type'] == 'STT_FUNC':
                size = target.ends[at] - at if at in target.ends else None
                same = size == len(body) and compare(body, target.at(at, size), fields(f, rows, sym['st_value']))['relocation_qualified']
                out[name] = f"{at:#x} function, compiled {len(body)} B, target {size} B: {'equal outside fields' if same else 'DIFFERS'}"
            else:
                masked = {k for r in rows for k in range(r['r_offset'] - sym['st_value'], r['r_offset'] - sym['st_value'] + 8)}
                want = target.at(at, len(body))
                diff = {k for k in range(len(body)) if k not in masked and body[k] != want[k]}
                verdict = 'equal outside pointers' if not diff else 'DIFFERS'
                if diff and len(body) == 24 and diff <= set(range(8, 16)):
                    verdict = f"source location with the same line and column {struct.unpack('<II', body[16:])}, other path length"
                out[name] = f"{at:#x} constant, {len(body)} B: {verdict}"
    return out


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
    forward, backward = {}, {}
    for w in doc['windows']:
        start, end = w['start'], w['end']
        assert target.ends[start] == end, 'extent is not a complete FDE'
        at = w['source']['offset']
        body = bodies[at:at + end - start]
        want = target.at(start, end - start)
        assert sha(body) == w['source']['body_sha256'] and sha(want) == w['target_body_sha256']
        r = compare(body, want, w['relocations'])
        assert r['relocation_qualified'], hex(start)
        for row in w['relocations']:
            reached = target.reached(start, row)
            assert row['reached'] == reached, (hex(start), row, reached)
            assert forward.setdefault(row['to'], reached) == reached, ('one name, two places', row)
            assert backward.setdefault(reached, row['to']) == row['to'] or row['to'] in SHARED, ('one place, two names', row)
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
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _ in MATCHED:
                symbol, body, relocations = found[start]
                end = target.ends[start]
                assert len(body) == end - start, (hex(start), len(body), end - start)
                relocations = [dict(row, reached=target.reached(start, row)) for row in relocations]
                rows.append({'start': start, 'end': end, 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, end - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            doc = {'target_sha256': NODE_SHA, 'windows': rows, 'callees': callees(target, defined, rows)}
            path.write_text(json.dumps(doc, indent=1) + '\n')
        doc = json.loads(path.read_text())
        for w in doc['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'], 'rebuild differs'
            assert relocations == [{k: v for k, v in r.items() if k != 'reached'} for r in w['relocations']]
        assert callees(target, defined, doc['windows']) == doc['callees'], 'callees differ'
        for name, line in doc['callees'].items():
            print(line, name[:110])
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
