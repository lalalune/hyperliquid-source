# SPDX-License-Identifier: MIT
import hashlib,io,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo,FDE
def check(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

class Elf:
    def __init__(self, path, expected_sha=None):
        self.raw = Path(path).read_bytes()
        if expected_sha is not None:
            check(sha(self.raw) == expected_sha, 'target digest mismatch before ELF parsing')
        self.elf = ELFFile(io.BytesIO(self.raw))
        self.sections = [(s['sh_addr'], s.data()) for s in self.elf.iter_sections()
                         if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
    def read(self, addr, size):
        check(0 <= size <= 1000000, 'invalid size')
        for base, data in self.sections:
            if base <= addr and addr + size <= base + len(data):
                return data[addr-base:addr-base+size]
        raise ValueError('address outside file-backed allocation')
    def symbol(self, name):
        matches = self.elf.get_section_by_name('.symtab').get_symbol_by_name(name)
        check(matches and len(matches) == 1, 'unique symbol required')
        s = matches[0]
        return s['st_value'], s['st_size']
    def fde(self, start):
        h = self.elf.get_section_by_name('.eh_frame_hdr'); d = h.data()
        check(d[:4] == bytes.fromhex('011b033b'), 'unexpected EH header encoding')
        count = struct.unpack_from('<I', d, 8)[0]
        # Binary-search the real header; decode the selected FDE and its CIE.
        lo, hi = 0, count
        while lo < hi:
            mid = (lo+hi)//2
            addr = h['sh_addr'] + struct.unpack_from('<i', d, 12+8*mid)[0]
            if addr <= start: lo = mid+1
            else: hi = mid
        check(lo > 0, 'no preceding FDE')
        addr, off = struct.unpack_from('<ii', d, 12+8*(lo-1))
        eh = self.elf.get_section_by_name('.eh_frame')
        pos = h['sh_addr'] + off - eh['sh_addr']
        cfi = CallFrameInfo(io.BytesIO(eh.data()), eh['sh_size'], eh['sh_addr'],
                            self.elf.get_dwarf_info().structs, for_eh_frame=True)
        fde = cfi._parse_entry_at(pos)
        check(isinstance(fde, FDE), 'not FDE')
        check(fde['initial_location'] == h['sh_addr']+addr, 'EH index disagrees')
        check(fde['initial_location'] <= start < fde['initial_location']+fde['address_range'], 'outside FDE')
        return fde, pos, eh.data()[pos:pos+fde['length']+4]
