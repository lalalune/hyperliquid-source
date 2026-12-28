#!/usr/bin/env python3
"""RE-001: compare the quorum search of the vote tracker with its four #115 copies.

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
MATCHED = [(va, r'7tracker7quorums$') for va in (0x28aa370, 0x28ab0a0, 0x5373e40, 0x5374b70)]
FLAGS = '-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Quorum search of the vote tracker: 0x5373e40, 0x5374b70 and copies 0x28aa370, 0x28ab0a0', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.', 'Question: what does the 3,363-byte body in front of the single-event vote functions compute?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 34 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x28aa370,0x28ab093) | 3,363 | 3,231 | 3,227/3,227 | matched |', '| [0x28ab0a0,0x28abdc3) | 3,363 | 3,231 | 3,227/3,227 | matched, same compiled body |', '| [0x5373e40,0x5374b63) | 3,363 | 3,232 | 3,227/3,227 | matched, same compiled body |', '| [0x5374b70,0x5375893) | 3,363 | 3,232 | 3,227/3,227 | matched, same compiled body |', '', '[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 4 codegen units, no registry', 'dependency. [check.py](check.py) compares the complete FDEs, resolves every field, requires one name per place and one place', 'per name within a copy, and that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the', 'committed bodies. [offline.log](offline.log) has two builds with empty cargo homes and equal output.', '', '**One option is not the default:** `-C llvm-args=-import-instr-limit=70` (LLVM: 100). With 100, ThinLTO imports and inlines', 'the 554-byte `btree_map::Iter<Hash, Voters>::next`, which is a call in all four copies. Why it stays a call in #115 is open.', '', '**No callee is credited.** windows.json lists each compiled callee against the function its call reaches. The stake test,', 'the set collections, the deque clones, the row iterator, the vector drop and `grow_one` are stand-ins or differ.', '', '## Observations', '', '* Arguments: result slot, tracker, validator set, reference to a set of 20-byte keys. The result is a `Vec` of 104-byte rows.', '* The map at tracker+0x18 is walked through 0x4e18e60 (0x262e100). A value whose byte at +0x20 is 0 is skipped.', '* Each remaining value starts with an `L1Map` with 96-byte deque rows: a 32-byte key and two `L1Map`s at +0x20 and +0x40.', '* For such a row the 32-byte keys of the first map are collected into a set and given to 0x36c7f70 with the u64 at', '  validator set+0x58. If that is true, the 20-byte keys of the second map are collected too.', '* The second set passes if the f64 at tracker+0x38 is 0.0, or if the number of its keys contained in the fourth argument is', '  greater than that number times the length of the fourth argument.', "* On the first row that passes, byte +0x20 of the value becomes 0 and the row's key is copied behind it, both maps are", '  cloned, and (u64 map key, 32-byte key, two maps) is pushed. The search goes on with the next value.', '', '## Inferences', '', '* These are votes per u64 key and claim hash that become agreed once a stake quorum and a share of a user set signed.', '  The byte at +0x20 is the tag of a two-state value like `Result<Hash, ()>`. Names are ours.', '', '## What the match depends on', '', '* The skip test. As `is_err()` it is a comparison with zero, which LLVM weighs 3:5. As `if let Ok(_)` it is a truncation to', '  one bit, weighed 1:1. The weights round the frequency of two landing pads (clone of the first and of the second map)', '  differently and so decide which comes first: 2 bytes.', '* The instruction of that test. A truncation prints as `cmp 1; jne` when the next block in the IR is the loop body, else as', '  `cmp 0; je`. The loop has to leave (`is_none()`) before it unwraps the item, so that the exit lies in between.', '* The skipping loop is an iterator of its own. Written into the outer loop, its `next` shares a landing pad with the first', '  clone, and the body is 2 bytes short.', '* `filler!` functions of set sizes: they decide how rustc splits the harness into units. Without any one of them, other', '  callees are inlined.', '', '## Limits', '', 'Unwind data is not compared. Field order is fixed with repr(C). The contents of the 72-byte map values, tracker+0..0x18 and', 'validator set+0..0x58 are not read here. The functions 0x537aa60 and 0x537b870 (3,591 bytes) have another body.', '', '## Replay', '', 'From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs', 'pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-i3914-vote-quorums/check.py', 'python3 -B research/work-items/RE-001-i3914-vote-quorums/check.py --rebuild work/vq', 'python3 -B -m unittest research/work-items/RE-001-i3914-vote-quorums/test_packet.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['6e45c2cb4b0ecc40d0d7a4b91f7f27efc367d31117b53c172aa4d9007417b884  README.md', '00eb068c28c9fe970f8de6dec80915733d6a83075b8b8bb48afd92392a615a29  bodies.bin', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '97931e4fc30970d44c54b401c1fc8ffd452fd747771a8291b029172fff64527c  harness/Cargo.lock', 'a726e45478a0f3354f6f0c154265d3198cf660df27417a0a379d526c1eae9671  harness/Cargo.toml', '05f7558de67bd5c0065a697b419c3b58a7ed9329426aece4c4ddae2e7c8deeec  harness/base/Cargo.toml', 'a84b72655dc72d55590139040dd6c71a1c3de04e4027c5b1b0c41518db08f06e  harness/base/src/lib.rs', 'a05b467a11b1660e415f61c706558b8a816a229d8bbb836ebcf8ce80f4d32301  harness/src/lib.rs', '4986c405a0dcb4692ee6faf1d5d4ce7e210e27ae627268d8f7992a4d4a31134a  harness/src/main.rs', '0d5e4a9d798fcb31fcbf971ca079af4809b4d9f5824573025f11ce447f68ffdd  harness/src/tracker.rs', 'd97fc27e7211dbb7f5121f9491b6ffa5f77f9c9f5811302d2dc5786d6034e8e8  harness/src/users.rs', 'dc35a3ce1d0efcf988674a8d7587079801b3ccdb35149ecd7e2b9a05d0e42c3b  offline.log', 'd9026c48e1313190a4f49376834d0f52e00dbb0b3713e77a6a931d51c2a099a5  test_packet.py', '543fb14757e24368dc91b237fade31f36228254386ae1c1017e12af7453ebd26  windows.json']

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
