"""#115 ELF prediction view for the seven property-map functions."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import re
import struct

import capstone
from elftools.elf.elffile import ELFFile

TARGET = Path('artifacts/node/115/hl-node')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GROUP = (0x16913c0, 0x16914d0, 0x1691e20, 0x1694390, 0x16945a0, 0x1694600, 0x16957a0)
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def one(rows):
    result, = rows
    return result


def sha(buf):
    return sha256(buf).hexdigest()


def word(buf, pos=0):
    return struct.unpack_from('<i', buf, pos)[0]


def at_target(buf, va, off):
    return va + off + 4 + word(buf, off)


def instructions(buf, va):
    code = list(DIS.disasm(buf, va))
    check(sum(i.size for i in code) == len(buf), 'incomplete decode ' + hex(va))
    return code


class Outside:
    def __init__(self):
        check(sha(TARGET.read_bytes()) == DIGEST, 'invalid #115 node')
        self.base, self.parts, self.starts = {}, {}, {}
        self.dyn, self.imports, self.plt = {}, {}, {}
        with TARGET.open('rb') as f:
            elf = ELFFile(f)
            for name in ('.text', '.eh_frame', '.eh_frame_hdr', '.rodata',
                         '.data.rel.ro', '.plt', '.got', '.gcc_except_table'):
                s = elf.get_section_by_name(name)
                self.base[name], self.parts[name] = s['sh_addr'], bytearray(s.data())
            for section in ('.rela.dyn','.rela.plt'):
                rel = elf.get_section_by_name(section)
                tab = elf.get_section(rel['sh_link'])
                for slot, info, add in struct.iter_unpack('<QQq',rel.data()):
                    kind = info & 0xffffffff
                    if kind == 8:
                        self.dyn[slot] = add
                    elif kind in (6,7):
                        check(add==0, 'unexpected import addend')
                        self.imports[slot] = tab.get_symbol(info >> 32).name

        base = self.base['.eh_frame_hdr']
        hdr = self.parts['.eh_frame_hdr']
        check(hdr[:4] == bytes.fromhex('011b033b') and
              base+4+word(hdr,4)==self.base['.eh_frame'], 'frame header')
        for pc, fde in struct.iter_unpack('<ii',hdr[12:]):
            self.starts[base+pc] = base+fde
        check(len(self.starts)==word(hdr,8), 'index count')
        self.ordered = sorted(self.starts)
        self.frames = sorted(self.starts.values())
        self.hidden = []
        for va in GROUP:
            for name, address, order in [('.text',va,self.ordered),
                                         ('.eh_frame',self.starts[va],self.frames)]:
                end = order[bisect_right(order,address)]
                lo = address-self.base[name]
                self.parts[name][lo:lo+end-address] = b'\xcc'*(end-address)
                self.hidden.append((address,end))
        self.by_size = defaultdict(list)
        self.sizes = {}
        for va, pos in self.starts.items():
            if va in GROUP:
                continue
            first, size = struct.unpack('<ii',self.at(pos+8,8,'.eh_frame'))
            check(first+pos+8 == va, 'index destination')
            self.by_size[size].append(va)
            self.sizes[va] = size
        self.got = range(self.base['.got'], self.base['.got']+len(self.parts['.got']), 8)
        for off in range(16,len(self.parts['.plt']),16):
            stub = self.base['.plt']+off
            buf = self.at(stub,6,'.plt')
            check(buf[:2]==b'\xff\x25','unexpected PLT')
            self.plt[self.imports[at_target(buf,stub,2)]] = stub

    def at(self, address, n, section='.text'):
        pos = address-self.base[section]
        data = self.parts[section]
        check(n>=0 and 0<=pos and pos+n<=len(data) and
              all(address+n<=a or address>=b for a,b in self.hidden),'masked or invalid read')
        return bytes(data[pos:pos+n])

    def code(self, va):
        return instructions(self.at(va,self.sizes[va]), va)

    def matches(self, buf, offsets):
        pieces, first = [], 0
        for off in offsets:
            check(first<=off and buf[off:off+4]==bytes(4), 'nonzero compiler field')
            pieces.append((first,buf[first:off]))
            first = off+4
        pieces.append((first,buf[first:]))
        return [va for va in self.by_size[len(buf)]
                if all(self.at(va+off,len(chunk))==chunk for off,chunk in pieces)]

    def literal(self, raw):
        ro = self.parts['.rodata']
        return [self.base['.rodata'] + m.start() for m in re.finditer(re.escape(raw),ro)]

    def locations(self, path, line, col):
        strings = set(self.literal(path))
        data = struct.pack('<QQII',0,len(path),line,col)
        return [k for k,v in self.dyn.items() if v in strings and
                self.at(k,24,'.data.rel.ro')==data]

    def incoming(self, candidates):
        # Unaligned search, then verify the candidate from its indexed caller.
        found = {v:[] for v in candidates}
        base, data = self.base['.text'], self.parts['.text']
        cache = {}
        for match in re.finditer(rb'[\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]',data):
            off = match.end()
            if off+4>len(data):
                continue
            target = at_target(data,base,off)
            if target not in found:
                continue
            pc = base+match.start()
            idx = bisect_right(self.ordered,pc)
            if not idx:
                continue
            outer = self.ordered[idx-1]
            if outer not in self.sizes or pc>=outer+self.sizes[outer]:
                continue
            if outer not in cache:
                cache[outer] = {i.address+i.size-4:i for i in self.code(outer)
                                if (i.bytes[0] in (232,233) and i.size==5)
                                or ('rip' in i.op_str and i.mnemonic in ('call','jmp','lea'))}
            ins = cache[outer].get(base+off)
            if ins:
                found[target].append((outer,ins.address))
        return found
