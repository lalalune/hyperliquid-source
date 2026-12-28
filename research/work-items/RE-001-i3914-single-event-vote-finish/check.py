#!/usr/bin/env python3
"""RE-001: compare the end of a single-event vote with both #115 copies.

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
MATCHED = [(0x5375fa0, r'12finish_event$'), (0x28abef0, r'12finish_event$')]
FLAGS = '-C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · End of a single-event vote: 0x5375fa0 and copy 0x28abef0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.', 'Question: what does the 1,433-byte body between the vote quorum and tracker `add` functions do?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 17 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x5375fa0,0x5376539) | 1,433 | 1,370 | 1,365/1,365 | matched |', '| [0x28abef0,0x28ac489) | 1,433 | 1,369 | 1,365/1,365 | matched, same compiled body |', '', '[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, default codegen units and', 'LLVM options, no registry dependency. [check.py](check.py) compares the complete FDEs, resolves every field, requires one', 'name per place and one place per name within a copy, and that changing one unmasked byte fails.', '[test_packet.py](test_packet.py) repeats this on the committed bodies. [offline.log](offline.log) has two builds with empty', 'cargo homes and equal output.', '', '**No callee is credited.** Of the compiled callees only 0x1680cab equals the target outside fields. The others are', 'stand-ins, listed in windows.json: the claim comparison, claim drop and map removal have other bodies here.', '', '## Observations', '', '* Arguments: result slot and tracker. The key is a local that is passed by address (`lea rdx,[rsp+0x17]`) and never', '  written.', '* The map at tracker+0x18 gives up its record through 0x4dde7e0. A first word of 0x87 means there was none: the result', '  is None.', '* The 272-byte record is a 240-byte claim and an `L1Map` at +0xf0 from such claims to 64-byte rows. A first word of', '  0x86 means no claim. Tree nodes hold claims from +0x2c0 in steps of 0xf0; deque rows are 0x130 bytes.', "* With a claim that has a row, the 20-byte keys of the row's map at +0x20 are collected through 0x5348cf0. That set is", '  the result, a tag word and 24 bytes.', '* The record is then moved, and lookup and collection run again on the moved copy. This second set is dropped at once.', '', '## Inferences', '', '* Same source as the bridge function 0x53758a0 (RE-001-bridge-vote-finish-53758a0), with another key, claim and rule.', '  The rule applied to the second set left no code here.', '* The key has no bytes. A plain `()` local compiles to a dangling constant in some forms of the source, a unit struct', '  gave a stack address in every form tried. Its real type is open.', '* The tag is one 64-bit word with 134 values: only then is its niche larger than that of the map, so that None lands', '  at 0x87. The names of the values are not claimed.', '* Names are ours.', '', '## What the match depends on', '', '* `voters` must be inlined by cost, not by `#[inline(always)]`. Optimized alone first, it lets `collect` write into its', '  own result slot, and the tag is stored after the call. Inlined early, the set is built in a temporary and copied.', '* `L1Map::get` without a hint keeps `voters` under the limit before linking (285 against 250 with `get` inside).', "* No other by-value iteration over `BTreeSet<Address>` in the harness: then `dying_next` has one caller and the set's", '  drop is one 845-byte function, as in the target.', '', '## Limits', '', 'Unwind data is not compared. Field order is fixed with repr(C). tracker+0..0x18, row+0..0x20 and the contents of the', 'claim are not read here.', '', '## Replay', '', 'From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs', 'pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-i3914-single-event-vote-finish/check.py', 'python3 -B research/work-items/RE-001-i3914-single-event-vote-finish/check.py --rebuild work/vf', 'python3 -B -m unittest research/work-items/RE-001-i3914-single-event-vote-finish/test_packet.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['7fbb202d42264a5bf1c038c5e58d390f4682a49afa94e77839cd62f79a2d60c3  README.md', '193e4e0498f2e05c6fb0c23eb43368a1663789c697cb6c38c76f7ceaa0746ce8  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '97931e4fc30970d44c54b401c1fc8ffd452fd747771a8291b029172fff64527c  harness/Cargo.lock', '4ae490e5cbe425105a6c86081b30dedfdca423717fa8fd238aca2040ae6fb145  harness/Cargo.toml', '05f7558de67bd5c0065a697b419c3b58a7ed9329426aece4c4ddae2e7c8deeec  harness/base/Cargo.toml', 'a84b72655dc72d55590139040dd6c71a1c3de04e4027c5b1b0c41518db08f06e  harness/base/src/lib.rs', '396673bb4917bf2e7aee31f0d5548af063dea5e77cc291b79a02ab6d0fb939ab  harness/src/claim.rs', 'e5f5bea73bec4be2f5077c75a460dcec435eeff4dba83a38398c13a886fc5769  harness/src/lib.rs', 'd82b9901f6aa3cd0e207d6134d001e8267366e9545f03d9551628c7a0dc8c218  harness/src/main.rs', 'df298340ad3ad8bfd80bdd682303facbaae8ca0f6587fdba6258d368ccefe996  offline.log', 'f3a3b8c7c45b15769a08890f23d230c84f2753df7ce2fdbe3cd5b283b89aa516  test_packet.py', 'cb7f374489f15bc85fa3d61af7807aa3dc08675c849b21bb58b39d691118d40d  windows.json']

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
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='8')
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
        at_copy = f"{w['start']:#x} "
        for row in w['relocations']:
            name, at = row['to'], row['reached']
            if at_copy + name in out or name not in defined or not at.startswith('0x'):
                continue
            f, sym = defined[name]
            body, rows = f.body(sym)
            at = int(at, 16)
            if sym['st_info']['type'] == 'STT_FUNC':
                size = target.ends[at] - at if at in target.ends else None
                same = size == len(body) and compare(body, target.at(at, size), fields(f, rows, sym['st_value']))['relocation_qualified']
                out[at_copy + name] = f"{at:#x} function, compiled {len(body)} B, target {size} B: {'equal outside fields' if same else 'DIFFERS'}"
            else:
                masked = {k for r in rows for k in range(r['r_offset'] - sym['st_value'], r['r_offset'] - sym['st_value'] + 8)}
                want = target.at(at, len(body))
                diff = {k for k in range(len(body)) if k not in masked and body[k] != want[k]}
                verdict = 'equal outside pointers' if not diff else 'DIFFERS'
                if diff and len(body) == 24 and diff <= set(range(8, 16)):
                    verdict = f"source location with the same line and column {struct.unpack('<II', body[16:])}, other path length"
                out[at_copy + name] = f"{at:#x} constant, {len(body)} B: {verdict}"
    return out


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
    for w in doc['windows']:
        # Each copy has its own callees, so names and places pair up within one copy.
        forward, backward = {}, {}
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
            print(line, name[:130])
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
