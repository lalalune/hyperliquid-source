"""Blind placement of the relocations of nine transport windows, over the rules of the transport 4/4 packets.

The node image used for every lookup has 0xCC in all nine windows. Rules of earlier packets keep their names
(content, witness, unanimous, sibling, near, near-ref, sole, mark). Added here:
  content   also a first-party panic location: same line and column, and our file name ends in the #115 path
  group     several equal constants: the linker keeps the sections of one object together, and objects in one order.
            The constants of one compiled object are taken from one place, the one closest to what the eight
            unmeasured functions on each side of the window refer to (heuristic)
  tls       offset of a thread-local, read in unmeasured #115 functions with the code of a compiled user in any of the
            six builds; all of them must agree. The linker's rewrite of the instruction is applied with it.
  library   a crate function that only its symbol identifies here: the one function the registry labels with that symbol
  role      a stand-in callee, or one that only a heuristic places: the function other packets registered under the label in ROLES (nearest, if several)
  declared  an address other packets establish (CELLS)
library, role and declared take the identity of a callee from other packets. They are inputs, not findings of this one.
"""
from collections import defaultdict
from pathlib import Path
import re
import struct
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-raw-equal-wave6'))
import marks  # noqa: E402

alone, placer, plain, uc = marks.alone, marks.placer, marks.raw_equal.plain, marks.raw_equal.uc
GOTTPOFF, TPOFF32, STEP = 22, 23, 1 << 18
RIP = re.compile(r'\[rip ([+-]) (0x[0-9a-f]+)\]')
CELLS = {'_ZN4wire7PROGRAM': 0x64f0190,  # RE-009-node115-abci-program-label
         '_ZN8critical6report': 0x150b310}  # RE-001-i3906-dec24-crit-msg-payload
ROLES = {
    'wire12decode_block': 'net_utils bounded lz4 decoder', 'wire11Compression6record': 'sample tcp codec timing',
    'locks..Access$u20$as$u20$core..fmt..Display': 'profiled lock access formatter',
    'observer8Observer3new': 'latency observer constructor',
    'wire6Stream7connect28_': 'outbound stream connect poll (', 'drop_in_place$LT$wire..Stream$GT$': 'stream drop on replacement',
    'Option$LT$wire..Stream$GT$': 'optional stream cleanup', 'drop_in_place$LT$messages..Task$GT$': 'listener 64-byte event release',
    'Option$LT$tokio..runtime..Timer$GT$': 'listener timer entry drop',
    'drop_in_place$LT$messages..PeerView$GT$': 'consensus channels: drop peerview'}
CERTAIN = ('content', 'witness', 'unanimous', 'sole', 'mark', 'tls')
INPUT = ('library', 'role', 'declared')


class Node(placer.Node):
    def references(self, addresses):
        """As in placer.py, in small blocks: the whole-section arrays there cost most of the run time."""
        new = {a for a in addresses if a not in self.seen}
        if new:
            low, high, base = min(new), max(new), self.text['address']
            wanted = np.zeros(high - low + 3, bool)
            wanted[[a - low + 1 for a in new]] = True
            self.seen.update({a: [] for a in new})
            for shift in range(4):
                words = np.frombuffer(self.data, '<i4', (self.text['size'] - shift) // 4, self.text['offset'] + shift)
                for k in range(0, len(words), STEP):
                    to = words[k:k + STEP].astype(np.int64)
                    first = base + shift + 4 * k
                    to += np.arange(len(to), dtype=np.int64) * 4 + first + 4 - low + 1
                    np.clip(to, 0, high - low + 2, out=to)
                    for j in np.nonzero(wanted[to])[0]:
                        if not self.is_measured(first + 4 * int(j)):
                            self.seen[int(to[j]) + low - 1].append(first + 4 * int(j))
        return {a: self.seen[a] for a in addresses}


class Placer(marks.Placer):
    CELLS = CELLS

    def location(self, obj, sec, value, size):
        return super().location(obj, sec, value, size) or self.first_party(obj, sec, value, size)

    def first_party(self, obj, sec, value, size):
        raw, rels = obj.section(sec)[value:value + 24], obj.relocations(sec)
        if size not in (0, 24) or len(raw) != 24 or [at for at in rels if value <= at < value + 24] != [value]:
            return []
        _, index, add = rels[value]
        _, _, owner, start, _ = obj.syms[index]
        length, position = struct.unpack('<QQ', raw[8:])
        if not 0 < owner < len(obj.sh) or not obj.section_name(owner).startswith('.rodata') or length > 400:
            return []
        path = b'/' + obj.section(owner)[start + add:][:length]
        s, ro, found = self.node.target.secs['.data.rel.ro'], self.node.target.secs['.rodata'], []
        words = np.frombuffer(self.node.data, '<u8', s['size'] // 8, s['offset'])
        for j in np.nonzero(words[2:] == position)[0]:
            va, length = s['address'] + 8 * int(j), int(words[j + 1])
            at = self.node.pointer.get(va, 0) - ro['address'] + ro['offset']
            if 8 <= length < 400 and ro['offset'] <= at < ro['offset'] + ro['size'] and \
                    path.endswith(b'/' + self.node.data[at:at + length]):
                found.append(va)
        return found

    def near_by(self, start):
        """Addresses that the eight unmeasured functions on each side of the window name, relative to rip."""
        if start not in self.around:
            order = self.order
            i, out = order.index(start), set()
            before = [va for va in order[max(0, i - 40):i] if not self.node.is_measured(va)][-8:]
            for va in before + [va for va in order[i + 1:i + 40] if not self.node.is_measured(va)][:8]:
                for one in marks.ENGINE.disasm(self.node.target.body(va, self.node.target.fdes[va]['end'] - va), va):
                    at = RIP.search(one.op_str)
                    if at:
                        out.add(one.address + one.size + int(at[1] + at[2], 16))
            self.around[start] = sorted(out)
        return self.around[start]

    def together(self, obj, rows, fields, start):
        groups, self.around = defaultdict(dict), getattr(self, 'around', {})
        self.order = getattr(self, 'order', None) or sorted(self.node.target.fdes)
        mine = {id(obj) for obj in self.build.objects}
        for r in rows:
            index, add = fields[r[0]]
            _, owner, sec, _, _, kind = self.symbol(obj, index)
            if id(owner) not in mine or kind == placer.FUNC or r[1] != placer.PC32 or owner.sh[sec][2] & 0x30:
                continue
            what = owner.section_name(sec).split('..')[0]
            values = [r[4]] if r[3] == 'content' else r[5]
            if what in ('.rodata', '.data.rel.ro') and values:
                groups[id(owner), what].setdefault((sec, add), (sorted(set(values)), []))[1].append(r)
        for group in groups.values():
            sets, best, close = [v for v, _ in group.values()], [], self.near_by(start)
            if len(sets) < 2 or all(len(v) == 1 for v in sets):
                continue
            for centre in {x for v in sets for x in v}:
                pick = [min(v, key=lambda x: (abs(x - centre), x)) for v in sets]
                off = min((abs(c - x) for c in close for x in pick), default=0)
                best.append(((off, max(pick) - min(pick)), tuple(pick)))
            picks = {p for width, p in best if width == min(best)[0]}
            if len(picks) == 1:
                for value, (values, users) in zip(picks.pop(), group.values()):
                    if len(values) > 1:
                        for r in users:
                            r[3:] = ['group', value, values]

    def tls(self):
        """{thread-local: {place: offset}} of this build."""
        out = defaultdict(dict)
        for obj in self.build.objects:
            for names, sec, offset, size in obj.functions():
                uses = [(at - offset, plain(obj.text(obj.syms[index][0])), add if kind == TPOFF32 else 0)
                        for at, (kind, index, add) in obj.relocations(sec).items()
                        if kind in (GOTTPOFF, TPOFF32) and offset <= at < offset + size]
                for va in self.addresses((names[0], obj, sec, offset, size, placer.FUNC)) if uses and size >= 24 else ():
                    if not self.node.is_measured(va):
                        for at, name, add in uses:
                            out[name][va + at] = self.node.displacement(va + at) - add
        return out

    def known(self, name):
        """(rule, functions) that the registry names."""
        labels = alone.callees(self.node.target).labels
        symbol = re.sub(r'17h[0-9a-f]{16}E.*$', '', name).lower()
        found = [va for va, label in labels.items() if symbol.startswith('_zn5tokio') and symbol in label or
                 symbol.startswith('_zn') and len(symbol) > 24 and f' {symbol}' in label]
        if found:
            return 'library', found
        for part, role in ROLES.items():
            if part in name:
                return 'role', [va for va, label in labels.items() if role in label]
        return '', []

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        self.together(obj, rows, fields, start)
        for r in rows:
            if any(r[2].startswith(cell) for cell in CELLS) and r[3]:
                r[3] = 'declared'
            if r[3] not in ('', 'near', 'near-ref', 'sibling') or r[1] not in placer.KINDS:
                continue
            rule, found = self.known(r[2])
            if r[3] and rule != 'role':
                continue
            if len(found) > 1 and rule == 'role':
                found = [min(found, key=lambda va: (abs(va - start), va))]
            add = fields[r[0]][1]
            values = {s + add for va in found for s in self.node.slots.get(va, ())} if r[1] == placer.GOTPCREL else \
                {va + add for va in found}
            if len(values) == 1:
                r[3:] = [rule, values.pop(), []]
        return rows


def relax(body, at, kind):
    """The linker's rewrite of `mov reg, [rip + x]` into `mov reg, imm32` for a thread-local offset."""
    if kind == GOTTPOFF:
        placer.uc.require(body[at - 3] in (0x48, 0x4c) and body[at - 2] == 0x8b and body[at - 1] & 0xc7 == 5, 'GOTTPOFF load')
        body[at - 3:at] = bytes([0x49 if body[at - 3] == 0x4c else 0x48, 0xc7, 0xc0 | body[at - 1] >> 3])


def fill(body, start, fields):
    """The compiled body with the placed fields."""
    out = bytearray(body)
    for f in fields:
        at = f['offset']
        relax(out, at, f['kind'])
        out[at:at + 4] = struct.pack('<i', f['value'] if f['kind'] in (GOTTPOFF, TPOFF32) else f['value'] - start - at)
    return bytes(out)


def windows(builds, starts):
    """Rows of every window: {start: (body, rows)}. builds: name -> objects; starts: start -> name."""
    target = uc.load_target()
    node = Node(target, [(s, target.fdes[s]['end']) for s in starts])
    library, engines, shared, out = placer.library(), {}, defaultdict(dict), {}
    for name, blobs in builds.items():
        engines[name] = Placer(node, placer.Build(blobs, library))
        for symbol, places in engines[name].tls().items():
            shared[symbol].update(places)
    for start, name in starts.items():
        engine, size, found = engines[name], target.fdes[start]['end'] - start, []
        for obj in engine.build.objects:
            for _, sec, offset, length in obj.functions():
                if length == size:
                    body, fields = obj.body(sec, offset, size)
                    code = target.body(start, size)  # selects the compiled function by its code outside the fields
                    if uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code):
                        found.append((obj, sec, offset, bytes(body)))
        uc.require(len(found) == 1, f'{start:#x}: {len(found)} compiled functions')
        obj, sec, offset, body = found[0]
        rows = []
        for (at, kind, symbol, rule, value, copies), (_, _, add) in zip(
                engine.place(obj, sec, offset, size, start),
                (v for k, v in sorted(obj.relocations(sec).items()) if offset <= k < offset + size)):
            symbol = re.sub(r'(anon\.)[0-9a-f]{32}\.', r'\1', plain(symbol))  # the hash is that of the unit
            if kind in (GOTTPOFF, TPOFF32) and len(set(shared[symbol].values())) == 1:
                rule, copies = 'tls', sorted(shared[symbol])
                value = shared[symbol][copies[0]] + (add if kind == TPOFF32 else 0)
            rows.append(dict(offset=at, kind=kind, addend=add, symbol=symbol, rule=rule, value=value, copies=copies))
        out[start] = body, rows
    return out
