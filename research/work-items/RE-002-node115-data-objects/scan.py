#!/usr/bin/env python3
"""Pass 1: collect every data reference made by node #115 machine code.

Static only. Each function extent comes from its .eh_frame FDE. Code in .text
outside every FDE is scanned as its own range. The output is a cache under the
ignored work/ directory; every later pass reads it.
"""
import array
import bisect
import hashlib
import multiprocessing
from pathlib import Path
import pickle
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CACHE = ROOT / 'work/RE-002-node115-data-objects'
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

LEA, READ, WRITE, CALL = range(4)
SIZES = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'xmmword': 16, 'ymmword': 32,
         'zmmword': 64, 'tbyte': 10, 'xword': 10, 'fword': 6}
RIP = re.compile(r'(?:(\w+) ptr )?(?:[c-g]s:)?\[rip(?: ([+-]) (0x[0-9a-f]+|\d+))?\]')
SCALED = re.compile(r'(?:(\w+) ptr )?\[(\w+) \+ (\w+)\*4\]')


class Node:
    def __init__(self, path=NODE, check=True):
        self.data = data = path.read_bytes()
        if check and hashlib.sha256(data).hexdigest() != SHA256:
            raise ValueError('Not node #115')
        self.secs = [s for s in sections(data) if s['flags'] & 2]
        self.by = {s['name']: s for s in self.secs}
        self.loaded = [s for s in self.secs if s['type'] != 8 and not (s['flags'] & 0x400)]

    def section(self, va):
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size'] and s['name'] != '.tbss':
                return s['name']
        return None

    def raw(self, name):
        s = self.by[name]
        return self.data[s['offset']:s['offset'] + s['size']]

    def read(self, va, size):
        for s in self.loaded:
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                return self.data[off:off + size]
        s = self.by['.tdata']
        if s['address'] <= va and va + size <= s['address'] + s['size']:
            off = s['offset'] + va - s['address']
            return self.data[off:off + size]
        raise ValueError(f'{va:#x} is not file-backed')

    def functions(self):
        """FDE (start, end) pairs in .text, read from the .eh_frame_hdr table."""
        hdr, eh = self.by['.eh_frame_hdr'], self.by['.eh_frame']
        data, off, base = self.data, hdr['offset'], hdr['address']
        count = struct.unpack_from('<I', data, off + 8)[0]
        rows = []
        for i in range(count):
            start, fde = struct.unpack_from('<ii', data, off + 12 + 8 * i)
            fo = eh['offset'] + base + fde - eh['address']
            rows.append((base + start, base + start + struct.unpack_from('<I', data, fo + 12)[0]))
        return rows

    def relocations(self):
        """slot -> (type, symbol name, value). RELATIVE carries the target address."""
        syms, strs = self.raw('.dynsym'), self.raw('.dynstr')
        out = {}
        for name in ('.rela.dyn', '.rela.plt'):
            for off, info, add in struct.iter_unpack('<QQq', self.raw(name)):
                typ, sym = info & 0xffffffff, info >> 32
                label = ''
                if sym:
                    at = struct.unpack_from('<I', syms, 24 * sym)[0]
                    label = strs[at:strs.index(b'\0', at)].decode()
                out[off] = (typ, label, add)
        return out


_node = None


def _init():
    global _node
    _node = Node(check=False)


def _scan(job):
    """Return flat refs (function, insn, target, size, kind) and jump-table candidates."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    text = _node.by['.text']
    ro = _node.by['.rodata']
    lo, hi = ro['address'], ro['address'] + ro['size']
    rows, tables, bad = array.array('q'), [], []
    for index, start, end in job:
        code = _node.data[text['offset'] + start - text['address']:text['offset'] + end - text['address']]
        boundaries, leas, scaled, pos = set(), {}, [], start
        bounds = {}
        while pos < end:
            for addr, size, mnem, ops in md.disasm_lite(code[pos - start:], pos):
                boundaries.add(addr)
                pos = addr + size
                if '[rip' in ops:
                    m = RIP.search(ops)
                    disp = int(m[3], 0) if m[3] else 0
                    target = addr + size + (-disp if m[2] == '-' else disp)
                    if mnem == 'lea':
                        kind, width = LEA, 0
                        if lo <= target < hi:
                            leas.setdefault(target, []).append(addr)
                    else:
                        width = SIZES.get(m[1], 0)
                        kind = CALL if mnem in ('call', 'jmp') else WRITE if ops.lstrip().startswith(m[0]) and mnem[:3] not in ('cmp', 'tes', 'com', 'uco', 'vco', 'vuc', 'pus') else READ
                    rows.extend((index, addr, target, width, kind))
                elif mnem == 'movsxd':
                    m = SCALED.search(ops)
                    if m:
                        scaled.append(addr)
            if pos < end:
                bad.append(pos)
                pos += 1
        # A jump table starts at an address the function takes with lea. Every
        # cell is an i32 relative to the start and lands on an instruction
        # boundary of the same function.
        if scaled:
            starts = sorted(leas)
            for k, t in enumerate(starts):
                if t & 3:
                    continue
                at, count = t, 0
                limit = starts[k + 1] if k + 1 < len(starts) else hi
                while at + 4 <= limit:
                    off = ro['offset'] + at - lo
                    cell = struct.unpack_from('<i', _node.data, off)[0]
                    if cell == 0 or t + cell not in boundaries:
                        break
                    at, count = at + 4, count + 1
                if count >= 2:
                    tables.append((index, t, count))
    return rows.tobytes(), tables, bad


def ranges(node):
    text = node.by['.text']
    lo, hi = text['address'], text['address'] + text['size']
    rows = [r for r in node.functions() if lo <= r[0] < hi]
    out, at = [], lo
    for start, end in rows:
        if start > at:
            gap = node.read(at, start - at)
            if gap.strip(b'\xcc\x90\x00'):
                out.append((at, start, False))
        out.append((start, end, True))
        at = max(at, end)
    if at < hi and node.read(at, hi - at).strip(b'\xcc\x90\x00'):
        out.append((at, hi, False))
    return out


def scan(jobs=4):
    node = Node()
    funcs = ranges(node)
    rows = [(i, s, e) for i, (s, e, _) in enumerate(funcs)]
    chunks = [rows[i:i + 400] for i in range(0, len(rows), 400)]
    refs, tables, bad = array.array('q'), [], []
    with multiprocessing.get_context('fork').Pool(jobs, _init) as pool:
        for raw, t, b in pool.imap(_scan, chunks):
            refs.frombytes(raw)
            tables += t
            bad += b
    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / 'refs.pickle').open('wb') as handle:
        pickle.dump({'sha256': SHA256, 'funcs': funcs, 'refs': refs, 'tables': tables, 'bad': bad}, handle)
    return funcs, refs, tables, bad


def load():
    path = CACHE / 'refs.pickle'
    if not path.exists():
        scan()
    with path.open('rb') as handle:
        return pickle.load(handle)


if __name__ == '__main__':
    f, r, t, b = scan(int(sys.argv[1]) if len(sys.argv) > 1 else 4)
    print(f'{len(f)} ranges ({sum(not x[2] for x in f)} without FDE), {len(r) // 5} references, '
          f'{len(t)} jump-table candidates, {len(b)} undecoded bytes')
