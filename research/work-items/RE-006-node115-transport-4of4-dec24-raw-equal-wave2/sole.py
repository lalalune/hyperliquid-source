"""Placement of calls to functions that only one caller has, and of the shared data around them.

rules.py and placer.py work with every measured window blinded. The rules here work with one window blinded, the one
being placed:
  sole      the linker keeps a function only if something refers to it. A function without a pointer to it and without a
            reference from any code outside the window is therefore referred to by the window. The number of such
            functions must equal the number of compiled symbols still open, and the registry's identity of each (ROLES)
            tells which is which. Functions of the C libraries are left out: assembly refers to them in other ways.
  sibling   a symbol with several equal copies: the copy named by the nearest unmeasured #115 function that has the code
            of a compiled function with the symbol, usually another instance of the same generic (heuristic: one copy
            per codegen unit). Data without such a sibling keeps rule near-ref of placer.py
  content   panic locations: a location of the harness stands for a declared source position of #115 (SITES), which is
            looked up by file, line and column
  witness   thread-local offsets: the immediate of the relaxed instruction in unmeasured #115 functions whose code a
            compiled function with the same symbol has; all of them must agree
"""
import json
from pathlib import Path
import re
import struct
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave1'),
                str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave2')]
import placer  # noqa: E402
import rules  # noqa: E402

GOTTPOFF = 22
SITES = {}  # (end of the harness path, line, column) -> (file, line, column) in #115
ROLES = {}  # part of the compiled symbol -> part of the registry label
REGISTRY = placer.ROOT / 'research/byte-windows'


def thread_offset(code, at):
    """tpoff of `mov $tpoff, %reg`, the relaxed form of `mov sym@gottpoff(%rip), %reg`."""
    rex, op, modrm = code[at - 3:at]
    return struct.unpack_from('<i', code, at)[0] if rex & 0xf8 == 0x48 and op == 0xc7 and modrm & 0xf8 == 0xc0 else None


def fill(body, rows, start):
    """placer.fill, with thread-local loads rewritten as the linker relaxes them; their offsets are negative."""
    out = bytearray(body)
    for at, _, _, _, value in rows:
        if value < 0:
            rex, op, modrm = out[at - 3:at]
            placer.uc.require(rex & 0xfb == 0x48 and op == 0x8b and modrm & 0xc7 == 5, f'{start:#x}+{at:#x}: not a load')
            out[at - 3:at] = bytes([0x49 if rex & 4 else 0x48, 0xc7, 0xc0 | modrm >> 3 & 7])
            out[at:at + 4] = struct.pack('<i', value)
        else:
            out[at:at + 4] = struct.pack('<i', value - start - at)
    return bytes(out)


class References:
    """Every call, jump and lea in .text to an FDE start, by target; readers must leave out the window they place."""

    def __init__(self, target):
        text, self.starts = target.secs['.text'], np.array(sorted(target.fdes), dtype=np.int64)
        low, high = int(self.starts[0]), int(self.starts[-1])
        mark = np.zeros(high - low + 3, bool)
        mark[self.starts - low + 1] = True
        data, places, targets = np.frombuffer(target.data, 'u1', text['size'], text['offset']), [], []
        for shift in range(4):
            n = (text['size'] - shift) // 4
            place = shift + 4 * np.arange(n, dtype=np.int64)
            to = np.frombuffer(target.data, '<i4', n, text['offset'] + shift) + place + 4 + text['address']
            i = np.nonzero(mark[np.clip(to - low + 1, 0, high - low + 2)])[0]
            i = i[place[i] >= 2]
            one, two = data[place[i] - 1], data[place[i] - 2]
            real = (one & 0xfe == 0xe8) | (two == 0x0f) & (one & 0xf0 == 0x80) | (two == 0x8d) & (one & 0xc7 == 5)
            places.append(place[i][real] + text['address'])
            targets.append(to[i][real])
        self.places, self.targets = np.concatenate(places), np.concatenate(targets)
        rows = target.secs['.rela.dyn']
        rela = np.frombuffer(target.data, '<i8', rows['size'] // 8, rows['offset']).reshape(-1, 3)
        self.pointed = np.unique(rela[rela[:, 1] & 0xffffffff == 8][:, 2])

    def unreferenced(self, start, end):
        """Functions that nothing outside [start, end) refers to, other than by a reference to themselves."""
        outside = (self.places < start) | (self.places >= end)
        own = self.starts[np.searchsorted(self.starts, self.places, 'right') - 1]
        named = np.concatenate([self.targets[outside & (own != self.targets)], self.pointed])
        return [int(v) for v in np.setdiff1d(self.starts, named)]


class Callees:
    """Functions of #115 by who refers to them. For a window, references from inside it are left out."""

    def __init__(self, target):
        self.target, self.references, self.labels, self.native = target, References(target), {}, set()
        for path in sorted(REGISTRY.glob('*.json')):
            for window in json.loads(path.read_text())['windows']:
                if window.get('target') == 'node115':
                    self.labels[window['start']] = window['label'].lower()
                    if window.get('dependency') == 'native-libraries':  # assembly refers to these in other ways
                        self.native.add(window['start'])

    def only(self, start):
        """Functions outside the C libraries that nothing but the window at start refers to."""
        end = self.target.fdes[start]['end'] if start else 0
        return [v for v in self.references.unreferenced(start, end) if v not in self.native]

    def sole(self, start, symbols):
        """symbol -> its function; {} unless the open symbols and the functions correspond one to one."""
        found, out = self.only(start), {}
        for symbol in symbols:
            role = next(r for part, r in ROLES.items() if part in symbol)
            out[symbol] = [v for v in found if role in self.labels.get(v, '')]
        one = all(len(vs) == 1 for vs in out.values())
        return {s: vs[0] for s, vs in out.items()} if one and sorted(v for v, in out.values()) == found else {}


class Placer(rules.Placer):
    def __init__(self, node, build):
        super().__init__(node, build)
        self.callees = Callees(node.target)
        self.thread, self.siblings = {}, {}
        for obj in build.objects:
            for _, sec, offset, size in obj.functions():
                rows = [(at - offset, kind, i, add) for at, (kind, i, add) in obj.relocations(sec).items()
                        if offset <= at < offset + size and kind in (GOTTPOFF, *placer.KINDS)]
                if size < 24 or not rows:
                    continue
                for va in node.functions_like(obj, sec, offset, size):
                    if node.is_measured(va):
                        continue
                    code = node.target.body(va, size)
                    for at, kind, i, add in rows:
                        if kind == GOTTPOFF:
                            self.thread.setdefault(self.key(obj, i), set()).add(thread_offset(code, at))
                        else:
                            self.siblings.setdefault((self.key(obj, i), kind, add), set()).add(va + at)

    def location(self, obj, sec, value, size):
        raw, rels = obj.section(sec)[value:value + 24], obj.relocations(sec)
        if size in (0, 24) and len(raw) == 24 and [at for at in rels if value <= at < value + 24] == [value]:
            _, _, owner, start, _ = obj.syms[rels[value][1]]
            length, line, column = struct.unpack('<QII', raw[8:])
            if 0 < owner < len(obj.sh) and obj.section_name(owner).startswith('.rodata') and length < 400:
                path = obj.section(owner)[start + rels[value][2]:][:length].decode('utf-8', 'replace')
                for (tail, a, b), site in SITES.items():
                    if path.endswith(tail) and (a, b) == (line, column):
                        return self.position(*site)
        return super().location(obj, sec, value, size)

    def position(self, file, line, column):
        """Addresses of the panic locations of #115 with this file, line and column."""
        s, ro, want = self.node.target.secs['.data.rel.ro'], self.node.target.secs['.rodata'], file.encode()
        words, found = np.frombuffer(self.node.data, '<u8', s['size'] // 8, s['offset']), []
        for j in np.nonzero((words[2:] == line | column << 32) & (words[1:-1] == len(want)))[0]:
            va = s['address'] + 8 * int(j)
            at = self.node.pointer.get(va, 0) - ro['address'] + ro['offset']
            if self.node.data[at:at + len(want)] == want:
                found.append(va)
        return found

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        adds = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        for row in rows:
            index, add = adds[row[0]]
            if row[1] == GOTTPOFF:
                seen = self.thread.get(self.key(obj, index), set())
                row[3:] = ['witness', *seen, []] if len(seen) == 1 and None not in seen else ['', None, []]
            elif row[3] in ('near', 'near-ref'):
                places = self.siblings.get((self.key(obj, index), row[1], add), ())
                value = {p: p + self.node.displacement(p) for p in places}
                place = min((abs(p - start), p) for p in places)[1] if places else None
                known = place and value[place] in row[5]
                if known:
                    row[3:] = ['sibling', value[place], [place]]
                elif row[3] == 'near':
                    row[3:] = ['', None, []]
        open_calls = sorted({r[2] for r in rows if r[1] == placer.PLT32 and r[3] in ('', 'sibling')
                             and any(part in r[2] for part in ROLES)})
        for symbol, va in self.callees.sole(start, open_calls).items():
            for row in rows:
                if row[2] == symbol:
                    row[3:] = ['sole', va + adds[row[0]][1], []]
        return rows
