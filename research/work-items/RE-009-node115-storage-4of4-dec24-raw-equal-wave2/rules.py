"""Lookups added to placer.py of RE-006-node115-transport-4of4-dec24-raw-equal-wave1, all outside the windows.

  - librocksdb C functions by the registry's native-library windows (NATIVE): the registered start, or the one function
    with a branch to the start of the registered cold part
  - NUL-terminated strings of .rodata.str1.1: the linker keeps one copy, so only its merged range is searched
  - vtables whose entries name local functions by section and offset
  - panic locations of vendored crates: same line, column and path below the crate; the folder of the crate is
    vendor/<name>-<version> here and z_vendor/<name> in #115
  - declared cells: statics of the harness that stand for a cell of #115 known from another packet
"""
import bisect
import json
from pathlib import Path
import re
import struct
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave1'))
import placer  # noqa: E402

NATIVE = ROOT / 'research/byte-windows'
VENDOR = re.compile(r'.*/vendor/([a-z][\w-]*?)-\d+\.\d+[^/]*/(src/.*\.rs)')
MERGE_STRINGS = 0x32  # SHF_ALLOC | SHF_MERGE | SHF_STRINGS


def native_names():
    """C name -> (registered starts, registered starts of cold parts)."""
    names = {}
    for path in sorted(NATIVE.glob('*native-librar*.json')):
        for window in json.loads(path.read_text())['windows']:
            found = re.fullmatch(r'librocksdb-sys \S+ (unlikely\.)?(rocksdb_\w+)', window['label'])
            if found:
                names.setdefault(found[2], (set(), set()))[bool(found[1])].add(window['start'])
    return names


class Placer(placer.Placer):
    CELLS = {}  # symbol prefix -> address

    def __init__(self, node, build):
        self.native, self.home = native_names(), (None,) * 4
        self.strings = self.merged_range(node, build)
        super().__init__(node, build)

    @staticmethod
    def merged_range(node, build):
        """From the first to the last long string of the build that occurs once in .rodata as a whole string."""
        s, found = node.target.secs['.rodata'], []
        data = node.data[s['offset']:s['offset'] + s['size']]
        for obj in build.objects:
            for i, header in enumerate(obj.sh):
                if header[2] & MERGE_STRINGS == MERGE_STRINGS and obj.section_name(i) == '.rodata.str1.1':
                    for text in set(obj.section(i).split(b'\0')):
                        if len(text) >= 16 and data.count(b'\0' + text + b'\0') == 1:
                            found.append(data.index(b'\0' + text + b'\0') + 1)
        return (data, s['address'], min(found), max(found)) if found else None

    def branch_source(self, va):
        """The functions with a direct jump or call to va."""
        at, starts, out = self.node.text['offset'] - self.node.text['address'], sorted(self.node.target.fdes), set()
        for place in self.node.references({va})[va]:
            first, second = self.node.data[at + place - 2:at + place]
            if second in (0xe8, 0xe9) or first == 0x0f and second & 0xf0 == 0x80:
                out.add(starts[bisect.bisect_right(starts, place) - 1])
        return sorted(out - {va})

    def addresses(self, symbol):
        name, obj = symbol[:2]
        for prefix, address in self.CELLS.items():
            if name.startswith(prefix):
                return [address]
        if obj is None and name in self.native:
            hot, cold = self.native[name]
            return sorted(hot) or (self.branch_source(*cold) if len(cold) == 1 else [])
        return super().addresses(symbol)

    def data(self, obj, sec, value, size):
        if obj.sh[sec][2] & MERGE_STRINGS == MERGE_STRINGS and obj.section_name(sec) == '.rodata.str1.1' \
                and self.strings:
            data, base, low, high = self.strings
            text = obj.section(sec)[value:]
            text = text[:text.index(b'\0') + 1]
            found, at = [], data.find(b'\0' + text, low - 1)
            while 0 <= at <= high:
                found.append(base + at + 1)
                at = data.find(b'\0' + text, at + 1)
            return found
        return super().data(obj, sec, value, size) or self.location(obj, sec, value, size) or \
            self.vtable(obj, sec, value, size)

    def location(self, obj, sec, value, size):
        raw, rels = obj.section(sec)[value:value + 24], obj.relocations(sec)
        if size not in (0, 24) or len(raw) != 24 or [at for at in rels if value <= at < value + 24] != [value]:
            return []
        _, index, add = rels[value]
        _, _, owner, start, _ = obj.syms[index]
        length, position = struct.unpack('<QQ', raw[8:])
        if not 0 < owner < len(obj.sh) or not obj.section_name(owner).startswith('.rodata') or length > 400:
            return []
        path = VENDOR.fullmatch(obj.section(owner)[start + add:][:length].decode('utf-8', 'replace'))
        if not path:
            return []
        tail, s, ro = f'/z_vendor/{path[1]}/{path[2]}'.encode(), self.node.target.secs['.data.rel.ro'], \
            self.node.target.secs['.rodata']
        words, found = np.frombuffer(self.node.data, '<u8', s['size'] // 8, s['offset']), []
        for j in np.nonzero(words[2:] == position)[0]:
            va, length = s['address'] + 8 * int(j), int(words[j + 1])
            at = self.node.pointer.get(va, 0) - ro['address'] + ro['offset']
            if len(tail) <= length < 400 and ro['offset'] <= at < ro['offset'] + ro['size'] and \
                    self.node.data[at:at + length].endswith(tail):
                found.append(va)
        return found

    def vtable(self, obj, sec, value, size):
        raw = obj.section(sec)[value:value + size if size else None]
        rels = {at - value: r for at, r in obj.relocations(sec).items() if value <= at < value + len(raw)}
        if not rels or len(raw) % 8 or any(kind != placer.ABS64 for kind, _, _ in rels.values()):
            return []
        want = {}
        for i, (_, index, add) in rels.items():
            symbol = self.symbol(obj, index)
            _, owner, text, _, _, kind = symbol
            if kind == placer.SECTION and owner.section_name(text).startswith('.text'):
                entry = [f for f in owner.functions() if f[1:3] == (text, add)]
                want[i] = {a for names, s, o, n in entry
                           for a in self.addresses((names[0], owner, s, o, n, placer.FUNC))}
            else:
                want[i] = {a + add for a in self.addresses(symbol)}
        s = self.node.target.secs['.data.rel.ro']
        words = np.frombuffer(self.node.data, '<u8', s['size'] // 8, s['offset'])
        ok = np.ones(len(words) - len(raw) // 8 + 1, bool)
        for i in range(0, len(raw), 8):
            if i not in rels:
                ok &= words[i // 8:i // 8 + len(ok)] == struct.unpack_from('<Q', raw, i)[0]
        return [va for va in (s['address'] + 8 * int(j) for j in np.nonzero(ok)[0])
                if all(self.node.pointer.get(va + i) in w for i, w in want.items())]
