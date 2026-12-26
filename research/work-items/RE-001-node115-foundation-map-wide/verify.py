"""Bind L1Map entry widths, callers and collection operands on Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
direct = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-map-demotion/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

bucket, search = direct['bucket'], direct['search']
source, linked, sha = direct['source'], direct['linked'], direct['sha']
method, matches = direct['method'], direct['matches']
# Case index, row width, caller FDE, E8 operand's instruction address.
CASES = {
    0x3ccc050: (0, 40, 0x368eeb0, 0x368f4c3),
    0x3ccf380: (1, 64, 0x368b9d0, 0x368c0a7),
    0x3cd7e80: (1, 64, 0x368e2e0, 0x368e9a7),
    0x3ccdcb0: (1, 64, 0x368eeb0, 0x368f528),
    0x3ccdac0: (2, 64, 0x368fa30, 0x3690048),
    0x2db0e70: (3, 272, 0x28b02b0, 0x28b134c),
    0x4dca560: (3, 272, 0x5378220, 0x537891a),
    0x4dc50c0: (4, 616, 0x5b2a130, 0x5b2a21a),
    0x4dca370: (5, 616, 0x5b298d0, 0x5b299ba),
    0x4dc29d0: (6, 248, 0x57e7100, 0x57e714c),
    0x4dcae10: (7, 408, 0x57e6d40, 0x57e6d82),
}
OPEN = {0x3940590, 0x3939710, 0x393a980, 0x393eea0}
BRANCHES = {
    0x4dc29fe: 'cmp rax, 0x20',
    0x4dc2b31: 'cmp qword ptr [r14 + 0x18], 0x3f',
    0x4dc2b36: 'jbe 0x4dc2bc0',
    0x2db0e8a: 'jo 0x2db0f79', 0x2db0e97: 'je 0x2db0eec',
    0x4dca57a: 'jo 0x4dca669', 0x4dca587: 'je 0x4dca5dc',
    0x4dc50de: 'jo 0x4dc51a0', 0x4dc50fe: 'je 0x4dc514c',
    0x4dca38f: 'jo 0x4dca455', 0x4dca3ad: 'je 0x4dca3fb',
    0x4dcae2c: 'jo 0x4dcaf53', 0x4dcae4d: 'je 0x4dcaed3',
}


def inputs(directory):
    roots, objects = {}, {}
    for path in sorted(directory.glob('driver.wide.*.rcgu.o')):
        obj = bucket['Build'](path.read_bytes())
        for name, section, offset in obj.symbols:
            if not section:
                continue
            objects[name] = obj, section, offset
            match = re.fullmatch(r'_ZN4wide7CASE(\d{3})5ENTRY17h[0-9a-f]+E', name)
            if match:
                (pos, kind, add, (label, sec, ptr)), = obj.operands(section)
                require((pos, kind, add, ptr) == (offset, 1, 0, 0), 'method pointer')
                symbol = bucket['code_symbol'](obj, label, sec)
                require('l1_map18L1Map' in symbol and method(symbol) == 'entry', 'entry')
                roots[int(match[1])] = symbol
    require(set(roots) == set(range(8)), 'layout inputs')
    return objects, roots


def check_context(image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    sites = {}
    for start, (_, width, parent, pc) in CASES.items():
        instructions = {i.address: i for i in md.disasm(linked(image, parent), parent)}
        expected = b'\xe8'+struct.pack('<i', start-pc-5)
        require(bytes(instructions[pc].bytes) == expected, 'caller')
        for i in md.disasm(linked(image, start), start):
            if i.address in BRANCHES:
                require(f'{i.mnemonic} {i.op_str}' == BRANCHES[i.address], 'decision')
                sites[i.address] = i.bytes.hex()
            if i.mnemonic == 'imul' and i.op_str.startswith('rsi, rax, '):
                require(int(i.op_str.split()[-1], 0) == width, 'allocation stride')
    require(set(sites) == set(BRANCHES), 'missing branch')
    return sites


def controls(body, fields, target, addr, edges):
    def bound(data, p, edge):
        return addr + p + 4 + struct.unpack_from('<i', data, p)[0] == edge['destination']

    damaged = bytearray(target)
    damaged[0] ^= 1
    require(not compare(body, damaged, fields)['relocation_qualified'], 'changed opcode')
    damaged[0] ^= 1
    for field, edge in zip(fields, edges, strict=True):
        p = field['offset']
        require((p, field['addend']) == (edge['offset'], -4), 'field')
        require(bound(target, p, edge), 'linked operand')
        damaged[p] ^= 1
        require(compare(body, damaged, fields)['relocation_qualified'], 'displacement mask')
        require(not bound(damaged, p, edge), 'redirect')
        damaged[p] ^= 1


EXPECTED_VALIDATION_EXACT = ['ThinLTO replay c', '11 entries, 6300 bytes, 6090 raw', '13 decisions, 11 opcodes, 59 redirects checked', '40 new, 0 rechecked, 17134 bytes total.', 'ThinLTO replay d', '11 entries, 6300 bytes, 6090 raw', '13 decisions, 11 opcodes, 59 redirects checked', '40 new, 0 rechecked, 17134 bytes total.', '     Running tests/map_wide_rows.rs (work/foundation-wave20-integrated/test-liner/debug/deps/map_wide_rows-1186182511ab8320)', '', 'running 3 tests', 'test wide_ring_hit_stays_in_place_and_a_miss_preserves_both_segments ... ok', 'test sole_key_promotes_on_first_miss_and_stays_in_a_one_row_tree ... ok', 'test compact_248_byte_rows_keep_the_64_and_32_boundaries ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'lookup rc=0', 'promotion rc=0', 'demotion rc=0', 'removal rc=0', 'owned rc=0', 'timestamps rc=0']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if validation_exact_mismatch((_packet / 'validation.txt').read_text().splitlines()):
        raise SystemExit('validation.txt exact mismatch')

def verify(image, objects, roots):
    _exact_packet_check()
    sites = check_context(image)
    slot = search['memcmp_slot'](image)
    code, rows, helpers = bytearray(), {}, defaultdict(list)
    unresolved = set()

    def add(a, name, dep, **kwargs):
        body, fields = source(objects, name)
        target = linked(image, a)
        metrics = compare(body, target, fields)
        require(metrics['relocation_qualified'], f'body {a:#x}')
        rows[a] = dict(start=a, end=a+len(target), method=method(name), symbol=name, dependency=dep,
                       target_body_sha256=sha(target), source_body_sha256=sha(body), source_offset=len(code),
                       relocations=fields, comparison=metrics, **kwargs)
        code.extend(body)

    for a, (case, width, parent, pc) in CASES.items():
        name = roots[case]
        target = linked(image, a)
        edges = direct['calls'](image, objects, slot, name, a, target)
        controls(*source(objects, name), target, a, edges)
        for edge in edges:
            if 'target_size' not in edge:
                continue
            dest = edge['destination']
            if not matches(edge):
                require(dest in OPEN and 'IntoIter' in edge['symbol'], 'unmatched direct helper')
                unresolved.add(dest)
                continue
            helpers[dest].append(dict(parent=a, offset=edge['offset'], symbol=edge['symbol']))
        add(a, name, None, caller=parent, call=pc, layout=case, width=width, bindings=edges)
    require(unresolved == OPEN, 'reassess drop glue')
    parents = list(rows.values())
    print(f"{len(parents)} entries, {len(code)} bytes, {sum(r['comparison']['raw_equal_bytes'] for r in parents)} raw")
    for a, refs in sorted(helpers.items()):
        name = refs[0]['symbol']
        require('alloc' in name and all(source(objects, name) == source(objects, r['symbol'])
                                       for r in refs), 'helper identity')
        if method(name) == 'binary_search_by':
            build, section, _ = objects[name]
            for _, kind, addend, (label, _, _) in build.operands(section):
                require((kind, addend, label) == (9, -4, 'memcmp'), 'search import')
            require(search['bindings_ok'](a, linked(image, a), source(objects,name)[1], slot),
                    'search slot')
        add(a, name, 'rust-alloc', parents=refs)

    image.blob = bytearray(image.blob)
    for addr in sites:
        offset = image.offset(addr)
        image.blob[offset] ^= 1
        try:
            check_context(image)
        except (KeyError, ValueError):
            pass
        else:
            raise ValueError('changed branch')
        finally:
            image.blob[offset] ^= 1
    print(f"{len(sites)} decisions, {len(parents)} opcodes, {sum(len(p['bindings']) for p in parents)} redirects checked")
    registry = json.loads((HERE.parents[1] / "byte-windows.json").read_bytes())
    old = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"
           and w["evidence"] != str((HERE / "records.json").relative_to(HERE.parents[2]))}
    records, rechecked = [], []
    for addr, row in sorted(rows.items()):
        if addr in old:
            require(old[addr]["end"] == row["end"] and old[addr]["target_body_sha256"]
                    == row["target_body_sha256"], "existing interval")
            rechecked.append(dict(row, prior_id=old[addr]["id"]))
        else:
            records.append(row)
    print(f"{len(records)} new, {len(rechecked)} rechecked, {len(code)} bytes total.")
    return dict(target_sha256=SHA256, records=records, rechecked=rechecked), code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), *inputs(args.directory))
    for filename, content in [("records.json", json.dumps(doc, indent=2) + "\n"),
                              ("rebuilt.hex", code.hex() + "\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
