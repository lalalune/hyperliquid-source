"""Bounded static view. Erase all requested text, unwind and index rows together."""
from collections import defaultdict
from bisect import bisect_left, bisect_right
import re
import struct
from common import cs, digest_target, field_map, require, u, zeroed


def erase(inputs, fill):
    image = u.Image(digest_target(), u.TARGET_NAMES)
    buf = bytearray(image.data)
    # The parser locates records only to remove them. Do not expose the
    # original FDE addresses, LSDA pointers or header entries to the search.
    hdr = image.secs['.eh_frame_hdr']
    at = hdr['offset']
    require(buf[at:at+4] == bytes.fromhex('011b033b') and
            struct.unpack_from('<I', buf, at+8)[0] == len(image.fdes), 'unwind table header')
    ordered = sorted(image.fdes)

    def blank(sec, va, n):
        k = image._offset(sec, va)
        buf[k:k+n] = bytes([fill]) * n

    for a, (code, _) in inputs.items():
        blank('.text', a, len(code))
        fr = image.frame(a)
        blank('.eh_frame', fr['fde'], len(image._record_bytes(fr['fde'])))
        if fr['lsda_va']:
            blank('.gcc_except_table', fr['lsda_va'], (len(fr['lsda']) + 3) & -4)
        idx = at + 12 + bisect_left(ordered, a)*8
        pc, ptr = struct.unpack_from('<ii', buf, idx)
        require(pc + hdr['address'] == a and ptr + hdr['address'] == fr['fde'], 'header row')
        buf[idx:idx+8] = bytes([fill])*8
        del image.fdes[a]
    image._frames.clear()
    image.data = bytes(buf)
    return image


class View:
    def __init__(self, inputs, fill):
        self.image = i = erase(inputs, fill)
        self.starts = sorted(i.fdes)
        self.by_size = defaultdict(list)
        self.cie_starts = defaultdict(list)
        self.ref_cache = {}
        self.groups = defaultdict(list)
        self.dyn = defaultdict(list)
        for a in self.starts:
            self.by_size[i.fdes[a]['end']-a].append(a)
            self.cie_starts[i.fdes[a]['cie']].append(a)
        require(all(a not in i.fdes and i.body(a, len(b)) == bytes([fill])*len(b)
                    for a, (b, _) in inputs.items()), 'redaction')
        for va, name in i.slots.items():
            if name.startswith('0x') and self.in_section('.data.rel.ro', va, 24):
                ptr = int(name, 16)
                if self.in_section('.rodata', ptr):
                    off = i._offset('.data.rel.ro', va)
                    self.dyn[i.data[off+8:off+24]].append((va, ptr))

    def in_section(self, sec, addr, size=1):
        s = self.image.secs[sec]
        return s['address'] <= addr and addr+size <= s['address']+s['size']

    def body(self, a):
        return self.image.body(a, self.image.fdes[a]['end']-a)

    def fields(self, a):
        if a not in self.ref_cache:
            self.ref_cache[a] = field_map(self.body(a), a)
        return self.ref_cache[a]

    def refs(self, a):
        return {k: v[0] for k, v in self.fields(a).items()}

    def adjacent(self, a, count=1):
        j = bisect_left(self.starts, a)
        return self.starts[j-count:j], self.starts[j:j+count]

    def copies(self, code, offsets):
        matches = []
        for p in self.by_size[len(code)]:
            if zeroed(self.body(p), offsets) == code:
                require(list(self.refs(p)) == offsets, ('field list', hex(p)))
                matches.append(p)
        return matches

    def variants(self, a):
        ks = list(self.refs(a))
        return self.copies(zeroed(self.body(a), ks), ks)

    def cfi_divisions(self, cie):
        # Last FDE of a compilation unit may have four extra DW_CFA_nops.
        # This is a positive boundary feature. Its absence proves nothing.
        limits = []
        prev = 0
        for p in self.cie_starts[cie]:
            va = self.image.fdes[p]['fde']
            require(va > prev, 'CIE/text ordering')
            prev = va
            cfa = self.image._record_bytes(va)[16:]
            if cfa[-4:] == bytes(4) and u.trimmed(cfa) != cfa:
                limits.append(p)
        return limits

    def rodata(self, addr, n):
        require(self.in_section('.rodata', addr, n), 'literal')
        i = self.image
        off = i._offset('.rodata', addr)
        return i.data[off:off+n]

    def literals(self, text):
        s = self.image.secs['.rodata']
        data = memoryview(self.image.data)[s['offset']:s['offset']+s['size']]
        return [s['address']+m.start() for m in re.finditer(re.escape(text), data)]

    def descriptors(self, a):
        i = self.image
        off = i._offset('.data.rel.ro', a)
        tail = i.data[off+8:off+24]
        length, line, col = struct.unpack('<QII', tail)
        require(1 <= length <= 256, 'descriptor length')
        value = self.rodata(int(i.slots[a], 16), length)
        group = sorted(x for x, p in self.dyn[tail] if self.rodata(p, length) == value)
        require(a in group, 'missing descriptor')
        return dict(value=value.decode('ascii'), arg1=line, arg2=col, copies=group)

    def inbound(self, targets, lea=False):
        """Conservative raw sweep for direct E8/E9 or RIP LEA, inside disjoint FDEs.

        Match candidate instructions separately at every byte. Verify each
        deciding reference with the decoded function, including field offset.
        """
        s = self.image.secs['.text']
        data = memoryview(self.image.data)[s['offset']:s['offset']+s['size']]
        pattern = rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]' if lea else rb'[\xe8\xe9]'
        users = defaultdict(list)
        for m in re.finditer(pattern, data[:-4]):
            k, pc = m.end(), s['address']+m.start()
            to = s['address']+k+4+struct.unpack_from('<i', data, k)[0]
            if to in targets:
                p = self.starts[bisect_right(self.starts, pc)-1]
                if p <= pc and s['address']+k+4 <= self.image.fdes[p]['end']:
                    users[to].append((p, s['address']+k-p))
        return users

    def validate(self, dest, site, mnemonics):
        p, k = site
        length = 3 if 'lea' in mnemonics else 1
        pc = p + k - length
        if p not in self.groups:
            decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            self.groups[p] = {address: (size, name)
                              for address, size, name, _ in decoder.disasm_lite(self.body(p), p)
                              if name in ('call', 'jmp', 'lea')}
        size, name = self.groups[p][pc]
        require(size == length + 4 and name in mnemonics and
                field_map(self.image.body(pc, size), pc)[length] == (dest, pc, name),
                ('disjoint instruction', hex(p), k))
