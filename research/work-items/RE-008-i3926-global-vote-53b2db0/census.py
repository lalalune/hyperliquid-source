"""Compare both VoteGlobalAction writers called by the consensus vote-state pair."""
import argparse
from collections import Counter
import json
import re
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'research/work-items/RE-010-alt-action-serializers'))
from rebuild import Image, NODE, SHA, read_object, compare, digest, require
from byte_progress import summarize

WINDOW_PREFIX = 'node115-consensus-vote-global-'
CASES = [(0x53b2db0, 0x5369f10, 0x536a031, 'buffered'),
         (0x53b52a0, 0x536b400, 0x536b517, 'vector')]


def stable(name):
    # Only the displayed symbol disambiguator changes across staging paths.
    # All lookups, branch pairing and comparisons use the full local name.
    return re.sub(r'17h[0-9a-f]{16}E$', 'E', name)


def load(base):
    shared, functions = {}, {}
    pattern = 'out/x86_64-unknown-linux-gnu/release/deps/alt_action_harness-*.rcgu.o'
    for path in sorted(base.glob(pattern)):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        funcs, data = read_object(path)
        shared.update(data)
        for sym, body, fields in funcs:
            functions.setdefault(sym, []).append((body, fields))
    return shared, functions


def inspect(image, va, body, fields, shared, functions):
    target = image.body(va)
    result = compare(body, target, [r for r, _ in fields])
    require(result['relocation_qualified'], 'non-relocation difference')
    refs, edges, counts = {}, [], Counter()
    for r, (kind, value) in fields:
        offset = r['offset']
        dest = image.operand(va, offset)
        if r['kind'] == 2 and kind == 'symbol':
            kind, value = shared[value]
        counts[kind] += 1
        edge = dict(offset=offset, destination=hex(dest))
        if kind == 'symbol':
            require(r['kind'] == 4 and r['addend'] == -4 and body[offset-1] == 0xe8, r)
            require(dest in image.ends, dest)
            require(refs.setdefault(value, dest) == dest, value)
            edge['callee'] = stable(value)
        elif kind == 'bytes':
            data = bytes.fromhex(value)
            require(r['kind'] == 2 and data and image.at(dest, len(data)) == data, edge)
            edge['literal'] = data.decode()
        elif kind == 'table':
            require(r['kind'] == 2 and len(value) == 114, edge)
            table = struct.unpack('<114i', image.at(dest, 456))
            targets = [dest + disp - va for disp in table]
            require(targets == value and all(0 <= t < len(body) for t in targets), edge)
            require(targets != targets[1:] + targets[:1], 'rotated table')
            edge['arm_offsets'] = targets
        else:
            raise ValueError(kind)
        edges.append(edge)
    require(counts == {'symbol': 130, 'bytes': 283, 'table': 1} and len(refs) == 75, counts)
    outcomes, helpers = Counter(), []
    for name, dest in sorted(refs.items(), key=lambda item: item[1]):
        (compiled, rels), = functions[name]
        original = image.body(dest)
        row = dict(name=stable(name), destination=hex(dest), source_bytes=len(compiled),
                   target_bytes=len(original), source_hash=digest(compiled), target_hash=digest(original))
        status = 'different extent'
        if len(compiled) == len(original):
            local = compare(compiled, original, [r for r, _ in rels])
            status = 'qualified' if local['relocation_qualified'] else 'different code'
            row['different_outside_fields'] = len(local['non_relocation_difference_offsets'])
        row['status'] = status
        outcomes[status] += 1
        helpers.append(row)
    return outcomes, result, edges, helpers


def analyze(base, control):
    image = Image(NODE.read_bytes())
    shared, functions = load(base)
    candidates = sorted(name for name in functions if 'VoteGlobalAction' in name
                        and '9serialize17h' in name and len(functions[name][0][0]) > 5000)
    require(len(candidates) == 2, candidates)
    print('RE-008 #3926 node115', SHA)
    records, seen, archive, selected = [], {}, bytearray(), set()
    for va, parent, site, writer in CASES:
        require(image.ends[va] == va + 9445, hex(va))
        ins = Cs(CS_ARCH_X86, CS_MODE_64).disasm(image.body(parent), parent)
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == hex(va)
                    for i in ins), hex(site))
        target = image.body(va)
        print(hex(va), writer, 'target', len(target), digest(target))
        scored = []
        for name in candidates:
            (body, fields), = functions[name]
            print(name, len(body), digest(body))
            if control:
                require(len(body) == 9377, 'unexpected control extent')
                continue
            outcomes, result, edges, helpers = inspect(image, va, body, fields, shared, functions)
            print('helper comparisons', dict(outcomes))
            scored.append((outcomes['qualified'], name, result, edges, helpers))
        if control:
            continue
        scored.sort(reverse=True)
        (score, name, result, edges, helpers), other = scored
        require(score > other[0], 'ambiguous pair')
        (body, fields), = functions[name]
        relocs = [r for r, _ in fields]
        masked = {i for r in relocs for i in range(r['offset'], r['offset']+4)}
        available = [i for i in range(len(body)) if i not in masked]
        for i in [available[0], available[len(available)//2], available[-1]]:
            broken = bytearray(body)
            broken[i] ^= 1
            require(not compare(broken, target, relocs)['relocation_qualified'], i)
        try:
            compare(body[:-1], target, relocs)
        except ValueError:
            pass
        else:
            raise ValueError('accepted truncation')
        if body not in seen:
            seen[body] = len(archive)
            archive.extend(body)
        print('selected', name[-18:], score, 'vs', other[0], 'raw', result['raw_equal_bytes'])
        selected.add(name)
        for _, (_, local) in fields:
            if isinstance(local, str) and local in functions:
                print('local', local)
        records.append(dict(start=va, end=image.ends[va], label=writer, parent=hex(parent),
                            site=hex(site), symbol=stable(name), source_offset=seen[body],
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=relocs, references=edges, helpers=helpers, comparison=result))
    if control:
        print('Both original extents rejected')
        return
    require(len(selected) == 2, 'not a bijection')
    summary = summarize([r['comparison'] for r in records])
    print(summary)
    print('per FDE: 114 arms, 283 literals, 130 calls checked, mutations and truncation rejected')
    return bytes(archive), dict(target_sha256=SHA, summary=summary, records=records)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    windows = []
    for i, row in enumerate(records):
        a, b = row['start'], row['end']
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', component='consensus', target='node115',
            label=f"VoteGlobalAction vote-state RMP {row['label']} ({a:#x})",
            start=a, end=b, target_body_sha256=row['target_body_sha256'],
            source=dict(path=path, encoding='binary', offset=row['source_offset'],
                        length=b-a, body_sha256=row['source_body_sha256']),
            source_kind='Rust 1.95.0 ThinLTO vote_global model with distinct numeric types',
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC',
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('base', type=Path)
    parser.add_argument('--control', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    result = analyze(args.base, args.control)
    if result:
        bodies, doc = result
        for name, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, separators=(',', ':'), sort_keys=True)+'\n').encode())]:
            print(name, digest(data))
            if args.record:
                (HERE / name).write_bytes(data)
            else:
                require((HERE / name).read_bytes() == data, name)
