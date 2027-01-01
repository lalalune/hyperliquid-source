#!/usr/bin/env python3
"""RE-001: compare the JSON seed reader of a perp dex's books with #115 0x3f81d30.

  check.py --build DIR   run build.sh into the fresh directory DIR (under work/), write bodies.bin and windows.json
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
MATCHED = [(0x3f81d30, r'11PhantomDataNtCs\w+_15perp_books_seed5BooksENt\w+_15DeserializeSeed11deserialize')]
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
sha = lambda b: hashlib.sha256(b).hexdigest()


EXPECTED_README_MD_EXACT = ["# RE-001 #3914 · Reader of a perp dex's books from JSON: 0x3f81d30", '', 'Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.', 'Question: [RE-010-dex-perpdex-book](../RE-010-dex-perpdex-book/README.md) left open why 0x3f81d30 needs 735 bytes while its', 'build gives 719. What is the function?', '', '## Result', '', '| FDE | Bytes | Raw equal | Outside 27 fields | Status |', '| --- | ---: | ---: | ---: | --- |', '| [0x3f81d30,0x3f8200f) | 735 | 628 | 627/627 | matched |', '', 'It is not `deserialize_seq` but the seed, `<PhantomData<Books> as DeserializeSeed>::deserialize`, for a wrapper around the', "vector of books, with serde_json's sequence reader inlined.", '', '* It lies in the run 0x3f80c30..0x3f87b5b of seed readers, not among the `deserialize_seq` bodies (0x3fbd7c0 onwards).', '* Like the others in that run it returns without `mov rax, rbx`. All 39 registered `deserialize_seq` windows of 690 to 800', '  bytes have that move. The 719-byte build is a `deserialize_seq` with it, and one constant is loaded elsewhere.', '', '[driver.rs](driver.rs) is our Rust, linked by [build.sh](build.sh) to the state library of RE-010-dex-perpdex-json with the', 'book layout of RE-010-dex-perpdex-book (rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, vendored', 'crates only). [check.py](check.py) compares the complete FDE, resolves every field, requires one name per place and one', 'place per name, and requires that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the', 'committed body. [offline.log](offline.log) has two builds with empty cargo homes.', '', 'Direct callees, none credited here: 10 of 12 are equal outside their fields, among them `visit_seq` (0x389b9f0), `end_seq`', '(0x3ef3560) and the book drop (0x3d964d0). `peek_error` differs (207 against 102 bytes) and `sdallocx` is a stub. The', 'expected-type table and both source locations are equal outside pointers.', '', '## What the match depends on', '', '| Change | Effect |', '| --- | --- |', '| books read as a plain vector | `deserialize_seq`, 719 bytes |', '| driver in one codegen unit | 735 bytes, 386 of them different |', '| the same and no second user of the `io::Error` drop | 687 bytes |', '', 'A second caller of `visit_seq` and of the `io::Error` drop are build devices for the codegen context. They and the', "hand-written passthrough are not claims about the node's source; the node may use a derived newtype.", '', '## Component', '', 'The only caller is the PerpDex reader 0x4042ae0 (two calls), which is dex-registry. The window is registered there as a', 'vendored-crates instance, like the vector reader 0x3fc7310. It does not count for l1-shared.', '', '## Limits', '', "Unwind tables are not compared. The wrapper's name is ours. This does not explain the temporary at rsp+0x60 of the caller,", 'which RE-010-dex-perpdex-json reproduces with a plain vector only.', '', '## Replay', '', 'From the repository root, with a fresh directory directly under work/. About three minutes. Static comparison only; no', 'built program or node is run. Needs pyelftools 0.33.', '', '```sh', 'python3 -B research/work-items/RE-001-i3914-perp-books-seed/check.py', 'python3 -B research/work-items/RE-001-i3914-perp-books-seed/check.py --rebuild work/pb', 'python3 -B -m unittest research/work-items/RE-001-i3914-perp-books-seed/test_packet.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['49f74fc804b6441cc009dd815fece0154b2f4f87acaa59e7e181b8e283df3f79  README.md', '6b7fb6b96318d3d3892ea5ad840a307c4e1b2dcefb73230c172f9e3157691188  bodies.bin', '3ebb07f779db2bb5ea3fb38aafa301d4e3d745ce9afb39447a3dfab271279682  build.sh', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '70755e4ae76b50b9fc6c4559344286afa39fcbeb0ea5febf2f188cb144db6758  driver.rs', '602ac317cfe1f10d36c60efd5f342028fae14877b49c624ea1f80512c0d85515  offline.log', 'a73c57eb4a4fea88a43a9cf950d088a43dd0fc81d42c9027a06b72c7247cbe86  test_packet.py', '82e04395af215631a2039f00070be7654d28275af32374cde3f7d3f0faf4734a  windows.json']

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
    subprocess.run(['bash', str(HERE.relative_to(ROOT) / 'build.sh'), str(directory)], check=True, cwd=ROOT,
                   env=dict(os.environ, CARGO_INCREMENTAL='0'))
    defined = functions(directory / 'books')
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
