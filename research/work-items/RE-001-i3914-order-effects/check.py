#!/usr/bin/env python3
"""RE-001: compare the order effect update and the drop glue of its list entries with #115.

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
MATCHED = [(0x3d97650, r'3VecNtNt.*7effects6EffectE10retain_mut'), (0x3d84b60, r'13drop_in_placeNtNtCs\w+_13order_effects7effects6EffectE')]
FLAGS = '-C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · Order effect list: update 0x3d97650 and the drop glue of its entries 0x3d84b60', '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.', 'Question: what does the loop behind the matched wrapper 0x44da740 do, and what are the entries it walks?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x3d97650,0x3d9788c) `Vec::retain_mut` with the closure of the update | 572 | 552 | 552/552 (5 fields) | matched |', '| [0x3d84b60,0x3d84f75) `drop_in_place` of an entry | 1,045 | 979 | 973/973 (18 fields) | matched, 8/8 jump table arms |', '', '[harness](harness/) is independent Rust: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, default', 'LLVM options, no registry dependency. [check.py](check.py) compares the complete FDEs, resolves every field, requires one', 'name per place and one place per name, compares the jump table at 0x7bda00 arm by arm, and requires that changing one', 'unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the committed bodies. [offline.log](offline.log) has', 'two builds with empty cargo homes.', '', '**Callees are not credited.** The drops of an order (0x3d8fc80), of a question (0x3d94d60) and of a pair of legs', '(0x3d84600) are registered elsewhere. Here the first two are equal outside their fields. The third and `dying_next`', '(0x3904b80) have the right length but differ, so those two are stand-ins.', '', '## Observations', '', '* Arguments: the vector and three references (u64, bool, f64). 0x44da740, the only caller, takes them by value.', '* Entries are 0x2c8 bytes with nine variants; the tag shares the first word with a dataful variant.', '* Only variant 1 is looked at. It holds an enum of three: an order at +0x10, an order at +0x8, and one without an order.', '* If the u64 at order+0x70 equals the first argument, then either the f64 is written to order+0x88 and the entry stays, or,', "  when the bool argument is set and the entry's own flag (+0x110 or +0x129) is clear, the entry is dropped and removed.", '* The glue gives the other variants: two vectors, a vector of 0x288-byte rows, three variants that are one such row, an enum', '  with four strings or the question at 0x3d94d60, and a map from 20-byte keys to vectors of 8-byte items.', '', '## Inferences', '', '* An order id, a price and "keep" flag are the natural reading; all names are ours. Type identity is not shown.', '* The enum with the question has a variant after it without drop glue: the glue treats every tag but 0 and 2 alike.', '', '## What the match depends on', '', '| Change | Effect |', '| --- | --- |', '| `_ => true` instead of naming the other variants, or `let else` for the order variant | 572 bytes, inner enum tested 0,1 instead of 2,1 |', '| flag copied out of the entry instead of referenced | 570 bytes |', "| no second user of the question's drop in the unit of `Vec` methods | 1,239 bytes, question inlined |", '| no by-value iteration over the first question set | 1,116 bytes, question 105 instead of 213 |', '| no variant after the question | 1,045 bytes, one switch in another order |', '', "The second users are build devices for the codegen context, not claims about the node's source.", '', '## Component', '', '0x44da740 is registered under exchange and is the only caller, so 0x3d97650 is registered there. The glue is a dependency', 'instance (rust-core, foundation) like the other drops in its run. Neither counts for l1-shared.', '', '## Limits', '', 'Unwind tables are not compared. Field order is fixed with repr(C); fields named `pad` are unread by these two functions.', "What the loop's caller means by the update is open.", '', '## Replay', '', 'From the repository root, with a fresh directory. Static comparison only; no built program or node is run. Needs', 'pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-i3914-order-effects/check.py', 'python3 -B research/work-items/RE-001-i3914-order-effects/check.py --rebuild work/oe', 'python3 -B -m unittest research/work-items/RE-001-i3914-order-effects/test_packet.py', '```']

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
                    out.setdefault(s.name, []).append((f, s))
            for index, rows in f.relas.items():
                if f.elf.get_section(index).name.startswith('.text'):
                    for r in rows:
                        name, s = f.symbol(r)
                        if s['st_shndx'] != 'SHN_UNDEF' and name.startswith(('.rodata', '.data')):
                            out.setdefault(name, []).append((f, s))
    return out


def fields(f, rows, lo):
    return [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
             'to': f.symbol(r)[0]} for r in rows]


def build(directory, target):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=FLAGS,
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='8')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q',
                    '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    defined = functions(directory / 'release/deps')
    found = {}
    for start, pattern in MATCHED:
        # Each codegen unit has its own copy of a drop glue; the one of the target's length is compared.
        copies = [(n, f, s) for n in defined if re.search(pattern, n) for f, s in defined[n]]
        size = target.ends[start] - start
        (name, f, sym), = [c for c in copies if c[2]['st_size'] == size]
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
            at = int(at, 16)
            size = target.ends.get(at, at) - at
            f, sym = next((c for c in defined[name] if c[1]['st_size'] == size), defined[name][0])
            body, rows = f.body(sym)
            if sym['st_info']['type'] == 'STT_FUNC':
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


def arms(defined):
    """Offsets in the drop glue that the compiled jump table leads to: entry i holds (arm - table)."""
    name, = [n for n in defined if n.startswith('.rodata.') and re.search(MATCHED[1][1], n)]
    size = 0x3d84f75 - 0x3d84b60
    for f, sym in defined[name]:
        rows = f.rows(sym['st_shndx'], sym['st_value'], 32)
        glue = [s for s in f.syms.iter_symbols() if re.search(MATCHED[1][1], s.name) and s['st_size'] == size]
        if glue and len(rows) == 8:
            assert all(r['r_info_type'] == 2 for r in rows)
            out = []
            for i, r in enumerate(rows):
                to = f.syms.get_symbol(r['r_info_sym'])
                assert to['st_shndx'] == glue[0]['st_shndx']
                out.append(to['st_value'] + r['r_addend'] - 4 * i - glue[0]['st_value'])
            return out
    raise AssertionError('no jump table')


def target_arms(target):
    return [0x7bda00 + d - 0x3d84b60 for d in struct.unpack('<8i', target.at(0x7bda00, 32))]


def verify(target, doc, bodies):
    assert doc['arms'] == target_arms(target), 'jump table arms'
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
        found, defined = build(Path(sys.argv[2]), target)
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
            doc = {'target_sha256': NODE_SHA, 'windows': rows, 'callees': callees(target, defined, rows),
                   'arms': arms(defined)}
            path.write_text(json.dumps(doc, indent=1) + '\n')
        doc = json.loads(path.read_text())
        for w in doc['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'], 'rebuild differs'
            assert relocations == [{k: v for k, v in r.items() if k != 'reached'} for r in w['relocations']]
        assert callees(target, defined, doc['windows']) == doc['callees'], 'callees differ'
        assert arms(defined) == doc['arms'], 'arms differ'
        for name, line in doc['callees'].items():
            print(line, name[:130])
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
