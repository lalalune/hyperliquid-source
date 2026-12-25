"""Read ELF records as data. Supports only the encodings used by these builds."""

import hashlib
import io
import json
import struct

from elftools.elf.elffile import ELFFile


def check(ok, message):
    if not ok:
        raise ValueError(message)


def only(values):
    value, = values
    return value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def i32(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def location(img, addr):
    kind, pointer, _ = img.dynamic[addr]
    n, line, col = struct.unpack("<QII", img.read(addr + 8, 16))
    check(kind == 8 and 0 < n < 256, "Location::file pointer")
    return dict(file=img.read(pointer, n).decode(), line=line, column=col)


def relas(elf, sec):
    rel = elf.get_section_by_name(".rela" + sec.name)
    if rel is not None:
        syms = elf.get_section(rel["sh_link"])
        for row in rel.iter_relocations():
            s = syms.get_symbol(row["r_info_sym"])
            idx = s["st_shndx"]
            dst = elf.get_section(idx) if isinstance(idx, int) else None
            label = s.name or dst.name
            yield (row["r_offset"], row["r_info_type"], row["r_addend"],
                   label, dst, s["st_value"], s["st_size"])


def frame(data, off):
    n = 4 + i32(data, off)
    check(off >= 0 and 8 <= n <= len(data) - off, "frame bounds")
    return data[off:off+n]


class Image:
    """ELF64 linked image. Optionally fail on reads in redacted spans."""

    def __init__(self, data, excluded=()):
        self.excluded = excluded
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        check(self.elf["e_type"] == "ET_DYN" and self.elf["e_machine"] == "EM_X86_64", "ELF")
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        self.segments = [(s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_offset"])
                         for s in self.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.dynamic = {}
        for k in (".rela.dyn", ".rela.plt"):
            sec = self.sections[k]
            symbols = self.elf.get_section(sec["sh_link"])
            for addr, info, add in struct.iter_unpack("<QQq", sec.data()):
                idx = info >> 32
                self.dynamic[addr] = (info & 0xffffffff, add, symbols.get_symbol(idx).name if idx else "")
        hdr = self.sections[".eh_frame_hdr"]
        self.table = hdr["sh_addr"]
        buf = hdr.data()
        check(buf[:4] == b"\x01\x1b\x03\x3b" and i32(buf, 8) * 8 + 12 == len(buf), "FDE index")
        self.frames = {}
        self.index = {}
        for i, (fn, fde) in enumerate(struct.iter_unpack("<ii", buf[12:])):
            cursor = self.table + 12 + i * 8
            if any(a <= cursor < b for a, b in excluded):
                continue
            self.frames[self.table + fn] = self.table + fde
            self.index[self.table + fn] = cursor

    def offset(self, addr, n):
        for start, end, off in self.segments:
            if start <= addr and addr + n <= end and n >= 0:
                return off + addr - start
        raise ValueError(("unmapped address", hex(addr), n))

    def read(self, addr, n):
        for start, end in self.excluded:
            check(max(addr, start) >= min(addr + n, end), "held-out bytes")
        off = self.offset(addr, n)
        return self.data[off:off+n]

    def frame(self, addr):
        length = 4 + i32(self.read(addr, 4), 0)
        check(8 <= length <= 4096, "frame length")
        return self.read(addr, length)

    def unwind(self, fn):
        fde = self.frames[fn]
        rec = self.frame(fde)
        check(fde + 8 + i32(rec, 8) == fn and rec[16] == 4, "FDE index and LSDA")
        cie = fde + 4 - i32(rec, 4)
        lsda = fde + 17 + i32(rec, 17)
        return fde, cie, lsda

    def plt_slot(self, symbol):
        got = only(addr for addr, (ty, _, sym) in self.dynamic.items() if ty == 7 and sym == symbol)
        sec = self.sections[".plt"]
        base = sec["sh_addr"]
        dest = only(base + i for i in range(0, sec["sh_size"], 16)
                    if self.read(base + i, 2) == b"\xff\x25" and
                    base + i + 6 + i32(self.read(base + i + 2, 4), 0) == got)
        return dest, got
