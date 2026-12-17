"""Place and check the three #115 listener delay polls without a compiler.

Every operand is predicted from the saved object relocations and from node
data outside the measured functions before any measured byte is compared.
"""
import bisect
import hashlib
import json
from pathlib import Path
import statistics
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
POLLS = {0x2a90a50: 955, 0x2c7f360: 955, 0x5a2f760: 784}
# Symbol fragment -> (label fragment, complete size) of a registered raw-equal body.
EXTERNAL = {
    '4time5sleep5sleep': ('_ZN5tokio4time5sleep5sleep17h', 409),
    'sleep..Sleep$u20$as$u20$core..future..future..Future': ('tokio..time..sleep..Sleep$u20$as$u20$core..future', 703),
    '34panic_const_async_fn_resumed_panic': ('34panic_const_async_fn_resumed_panic', 25),
    '28panic_const_async_fn_resumed': ('28panic_const_async_fn_resumed', 25),
    'TryFromFloatSecsErrorNtNtB7_3fmt7Display3fmt': ('TryFromFloatSecsErrorNtNtB7_3fmt7Display3fmt', 50),
    'core9panicking9panic_fmt': ('core9panicking9panic_fmt', 44),
    'core9panicking16panic_in_cleanup': ('core9panicking16panic_in_cleanup', 20),
}
LOCAL = {'tokio..runtime..Timer': 136, 'tokio..time..sleep..Sleep': 96, 'listener..wait': 114}
LOCAL_SOURCES = ('RE-002-node115-tokio-runtime-drops-link', 'RE-002-node115-tokio-delay-drops-link')
LU = b'base/src/lu.rs'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self, path=NODE):
        self.blob = path.read_bytes()
        require(sha(self.blob) == SHA256, 'node identity')
        u = struct.unpack_from
        phoff, shoff = u('<QQ', self.blob, 32)
        self.load = [u('<IIQQQQQQ', self.blob, phoff+56*i) for i in range(u('<H', self.blob, 56)[0])]
        self.load = [(v, o, n) for t, _, o, v, _, n, _, _ in self.load if t == 1]
        count, index = u('<HH', self.blob, 60)
        rows = [u('<IIQQQQIIQQ', self.blob, shoff+64*i) for i in range(count)]
        names = rows[index][4]
        self.sections = {self.cstr(names+r[0]): r for r in rows}
        self.relative, self.imports = {}, {}
        strings, symbols = (self.sections[n][4] for n in ('.dynstr', '.dynsym'))
        for name in ('.rela.dyn', '.rela.plt'):
            r = self.sections[name]
            for slot, info, add in struct.iter_unpack('<QQq', self.blob[r[4]:r[4]+r[5]]):
                if info & 0xffffffff == 8:
                    self.relative[slot] = add
                elif info & 0xffffffff in (6, 7):
                    self.imports[slot] = self.cstr(strings+u('<I', self.blob, symbols+24*(info >> 32))[0])
        # One GOT slot per address, using only pointers inside .got.
        got = self.sections['.got']
        self.got = {}
        for slot, dest in self.relative.items():
            if got[3] <= slot < got[3]+got[5]:
                self.got.setdefault(dest, []).append(slot)
        text, data = self.sections['.text'], self.sections['.data.rel.ro']
        self.pointers = sorted((s, d) for s, d in self.relative.items()
                               if data[3] <= s < data[3]+data[5] and text[3] <= d < text[3]+text[5])
        self.slots = [s for s, _ in self.pointers]
        self.data = data

    def cstr(self, at):
        return self.blob[at:self.blob.index(b'\0', at)].decode()

    def read(self, va, n):
        for start, off, size in self.load:
            if start <= va and va+n <= start+size:
                return self.blob[off+va-start:off+va-start+n]
        raise ValueError(f'unmapped {va:#x}')

    def locations(self, suffix, line, column):
        out, lo, n = [], self.data[3], self.data[5]
        raw = self.read(lo, n)
        want, at = struct.pack('<II', line, column), -1
        while (at := raw.find(want, at+1)) >= 0:
            slot = lo+at-16
            size, = struct.unpack_from('<Q', raw, at-8)
            if not at % 8 and slot in self.relative and size < 200 and \
                    self.read(self.relative[slot], size).endswith(suffix):
                out.append(slot)
        return out

    def neighbourhood(self, location):
        """Median .text pointer among the 16 vtable slots around one record."""
        i = bisect.bisect(self.slots, location)
        return statistics.median_low(d for _, d in self.pointers[i-8:i+8])


def registry():
    windows = load_registry(ROOT)['windows']
    return [w for w in windows if w['target'] == 'node115' and w['start'] not in POLLS
            and not w.get('relocations') and w.get('comparison_mode') is None]


def predict(node, windows, start, relocations):
    """Return (address, basis) for every object relocation, or (None, reason)."""
    def nearest(size):
        found = [w['start'] for w in windows if w['end']-w['start'] == size
                 and any(s in w['source']['path'] for s in LOCAL_SOURCES)]
        return min(found, key=lambda a: abs(a-start))

    def lu(line, column):
        return min(node.locations(LU, line, column), key=lambda a: abs(node.neighbourhood(a)-start))

    rodata = node.sections['.rodata']
    blob = node.read(rodata[3], rodata[5])
    out = []
    for r in relocations:
        name = r['symbol']
        if r['role'] == 'function' and name == '_Unwind_Resume':
            slot, = (s for s, n in node.imports.items() if n == name)
            plt = node.sections['.plt']
            stub, = (a for a in range(plt[3], plt[3]+plt[5], 16) if node.read(a, 2) == b'\xff\x25'
                     and a+6+struct.unpack('<i', node.read(a+2, 4))[0] == slot)
            out.append((stub, 'import stub'))
        elif r['role'] == 'function' and r['kind'] == 4:
            size, = (n for k, n in LOCAL.items() if k in name)
            out.append((nearest(size), 'nearest registered body'))
        elif r['role'] == 'function':
            if '9drop_slow' in name:
                hit = [w['start'] for w in windows if w['end']-w['start'] == r['callee_size']
                       and '9drop_slow' in w['label'] and w['start'] in node.got
                       and masked_equal(node.read(w['start'], r['callee_size']), r)]
            else:
                (label, size), = (v for k, v in EXTERNAL.items() if k in name)
                hit = [w['start'] for w in windows if label in w['label']
                       and w['end']-w['start'] == size and w['start'] in node.got]
            require(len(hit) == 1 and len(node.got[hit[0]]) == 1, f'ambiguous {name} {hit}')
            out.append((node.got[hit[0]][0], 'unique GOT slot of registered body'))
        elif r['role'] == 'table':
            cells, hits = r['labels'], []
            first = -1
            # cell i = (start + label) - table. Test each aligned table start.
            for at in range(0, len(blob)-4*len(cells), 4):
                base = rodata[3]+at
                if struct.unpack_from('<i', blob, at)[0] == start+cells[0]-base:
                    if struct.unpack_from(f'<{len(cells)}i', blob, at) == tuple(start+c-base for c in cells):
                        hits.append(base)
            require(len(hits) == 1, 'jump table')
            out.append((hits[0]+r['skip'], 'unique jump table content'))
        elif r['role'] == 'location':
            if r['path'].endswith('core/src/time.rs'):
                # The object stores this record before both first-party records.
                anchor = lu(75, 5)
                below = [a for a in node.locations(b'core/src/time.rs', r['line'], r['column']) if a < anchor]
                out.append((max(below), 'library Location preceding the unit record'))
            else:
                # Roles: Sleep constructor, the wait body, the outer body.
                out.append((lu(*{'call': (75, 5), 'wait': (74, 57), 'outer': (63, 46)}[r['location']]),
                            'Location in the unit neighbourhood'))
        else:
            require(r['role'] == 'literal', 'role')
            out.append((template(node, windows, bytes.fromhex(r['data'])), 'literal of registered bodies'))
    return out


def masked_equal(body, r):
    masks = {i for o in r['callee_relocations'] for i in range(o, o+4)}
    source = bytes.fromhex(r['callee'])
    return all(a == b or i in masks for i, (a, b) in enumerate(zip(body, source, strict=True)))


def template(node, windows, data):
    """The one address holding this format literal that raw-equal callers of panic_fmt load."""
    fmt, = (w['start'] for w in windows if 'core9panicking9panic_fmt' in w['label'] and w['end']-w['start'] == 44)
    slot, = node.got[fmt]
    found = set()
    for w in windows:
        body = node.read(w['start'], w['end']-w['start'])
        at = -1
        while (at := body.find(b'\x48\x8d\x3d', at+1)) >= 0 and at+7 < len(body):
            dest = w['start']+at+7+struct.unpack_from('<i', body, at+3)[0]
            call = body.find(b'\xff\x15', at+7, at+40)
            if call < 0 or call+6 > len(body) or \
                    w['start']+call+6+struct.unpack_from('<i', body, call+2)[0] != slot:
                continue
            try:
                if node.read(dest, len(data)) == data:
                    found.add(dest)
            except ValueError:
                pass
    return found.pop() if len(found) == 1 else None


def place(body, start, relocations, addresses):
    out = bytearray(body)
    for r, (dest, _) in zip(relocations, addresses, strict=True):
        if dest is not None:
            # PC-relative: S + A - P, with A = -4 for a field that ends the instruction.
            struct.pack_into('<i', out, r['offset'], dest-(start+r['offset']+4))
    return bytes(out)


def unmasked(relocations, addresses):
    return {i for r, (d, _) in zip(relocations, addresses, strict=True) if d is None
            for i in range(r['offset'], r['offset']+4)}


def check(node=None, windows=None):
    node, windows = node or Node(), windows or registry()
    saved = json.loads((HERE/'records.json').read_bytes())
    raw = (HERE/'unlinked-code.bin').read_bytes()
    linked = (HERE/'linked-code.bin').read_bytes()
    require(saved['target_sha256'] == SHA256, 'saved target')
    require([r['start'] for r in saved['records']] == sorted(POLLS), 'complete scope')
    totals = dict(bytes=0, unlinked=0, linked=0, fields=0, placed=0)
    for r in saved['records']:
        start, n = r['start'], POLLS[r['start']]
        body = raw[r['offset']:r['offset']+n]
        target = node.read(start, n)
        require((len(body), sha(body), sha(target)) == (n, r['source_sha256'], r['target_sha256']), 'body')
        where = predict(node, windows, start, r['source_relocations'])
        require([[d, b] for d, b in where] == r['placements'], f'placement {start:#x}')
        image = place(body, start, r['source_relocations'], where)
        require(image == linked[r['offset']:r['offset']+n] and sha(image) == r['linked_sha256'], 'image')
        skip = unmasked(r['source_relocations'], where)
        require(sorted(skip) == sorted(i for m in r['relocations'] for i in range(m['offset'], m['offset']+4)),
                'residual masks')
        bad = [i for i in range(n) if image[i] != target[i] and i not in skip]
        require(not bad, f'{start:#x} differs at {[hex(i) for i in bad[:8]]}')
        totals['bytes'] += n
        totals['unlinked'] += sum(a == b for a, b in zip(body, target, strict=True))
        totals['linked'] += sum(a == b for a, b in zip(image, target, strict=True))
        totals['fields'] += len(where)
        totals['placed'] += sum(d is not None for d, _ in where)
    require(totals == saved['totals'], 'totals')
    return totals


if __name__ == '__main__':
    print(SHA256, check())
