#!/usr/bin/env python3
"""Compare the mallctl tree of node #115 with the node arrays of jemalloc's ctl.c (vendored in this repository).

Only arrays whose entries are all plain NAME(..)/CTL(..)/CHILD(..) rows are compared; arrays that jemalloc writes
with its mutex macros are skipped and counted. The target is read, never run.
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from x86_115 import load_image  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = ROOT / ('src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-'
                 'ge13ca993e8ccb9ba9847cc330696e02839f328f7/jemalloc/src/ctl.c')
SOURCE_SHA256 = 'feae29fc9452f3f40b1774d8e123621a407bb164dcc314f5378196918d9a0d31'
SUPER_ROOT = 0x64DA4C0


def source_arrays(text: str) -> tuple[dict[str, list[tuple[str, str, str]]], list[str]]:
    arrays, skipped = {}, []
    for name, body in re.findall(r'static const ctl_named_node_t\s+(\w+)_node\[\]\s*=\s*\{(.*?)\n\};', text, re.S):
        body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
        rows = re.findall(r'\{NAME\("([^"]*)"\),\s*(CTL|CHILD)\((?:named,|indexed,)?\s*(\w+)\)\}', body)
        if len(rows) == body.count('NAME(') and '#' not in body and 'OP(' not in body:
            arrays[name] = rows
        else:
            skipped.append(name)
    return arrays, skipped


def compare(arrays: dict, q, cstr, rel: dict[int, int]) -> list[str]:
    """Names of the compared arrays, reached from root_node through named children only."""
    done = []
    todo = [(rel[SUPER_ROOT + 24], 'root', q(SUPER_ROOT + 16))]
    while todo:
        start, name, count = todo.pop()
        rows = arrays.get(name)
        if rows is None:
            continue
        if count != len(rows):
            raise ValueError(f'{name}_node: {count} entries in the target, {len(rows)} in ctl.c')
        for i, (label, kind, child) in enumerate(rows):
            node = start + 40 * i
            got = (cstr(rel[node + 8]).decode('ascii'), 'CHILD' if q(node + 16) else 'CTL')
            if got != (label, kind):
                raise ValueError(f'{name}_node[{i}]: {got} in the target, {(label, kind)} in ctl.c')
            if kind == 'CHILD' and q(rel[node + 24]) & 0xFF:
                todo.append((rel[node + 24], child, q(node + 16)))
        done.append(name)
    return done


def main() -> int:
    raw = TARGET.read_bytes()
    text = SOURCE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != TARGET_SHA256 or hashlib.sha256(text).hexdigest() != SOURCE_SHA256:
        raise ValueError('Input digest mismatch')
    rel = load_image(TARGET, TARGET_SHA256).relative()
    secs = [s for s in sections(raw) if s['name'] in ('.rodata', '.data.rel.ro')]

    def at(va: int, n: int) -> bytes:
        s = next(s for s in secs if s['address'] <= va < s['address'] + s['size'])
        return raw[s['offset'] + va - s['address']:][:n]

    def q(va: int) -> int:
        return struct.unpack('<Q', at(va, 8))[0]

    def cstr(va: int) -> bytes:
        return at(va, 256).split(b'\0')[0]

    arrays, skipped = source_arrays(text.decode())
    done = compare(arrays, q, cstr, rel)
    print(f'{len(done)} node arrays of ctl.c equal the target in names, order and kind '
          f'({sum(len(arrays[n]) for n in done)} entries): {" ".join(sorted(done))}')
    print(f'Not compared, macro-built: {" ".join(skipped) or "none"}; '
          f'not reached through named children: {" ".join(sorted(set(arrays) - set(done))) or "none"}')
    for label, change in (('swapped entries', lambda r: r.insert(0, r.pop(1))),
                          ('missing entry', lambda r: r.pop()),
                          ('leaf as child', lambda r: r.__setitem__(0, (r[0][0], 'CHILD', r[0][2])))):
        bad = {k: list(v) for k, v in arrays.items()}
        change(bad['root'])
        try:
            compare(bad, q, cstr, rel)
        except ValueError as exc:
            print(f'PASS {label}: rejected ({exc})')
        else:
            raise AssertionError(f'{label} was accepted')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
