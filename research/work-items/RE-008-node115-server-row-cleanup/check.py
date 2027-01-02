"""Static helper comparison for the consensus bracketed residual at 0x2c82830."""
from pathlib import Path
import hashlib
import io
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
import fde_extents
import byte_progress

def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(i):
    path, = sorted((ROOT/"work/rows-ownership"/f"out{i}").glob("row_drop.row_drop.*.o"))
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    name, = [s.name for s in elf.iter_sections() if s.name.startswith(".text.") and "..Rows$" in s.name]
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name[6:])
    body = elf.get_section_by_name(name).data()
    assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and sym["st_size"] == len(body)
    rel = elf.get_section_by_name(".rela"+name)
    rows = [dict(offset=r["r_offset"], width=4, type=r["r_info_type"], addend=r["r_addend"],
                 symbol=elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name)
            for r in rel.iter_relocations()]
    print(name, len(body), sha(body), rows)
    return body, rows


def main():
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-008 #115", sha(data))
    elf = ELFFile(io.BytesIO(data))
    def read(va, n):
        offset, = elf.address_offsets(va, n)
        return data[offset:offset+n]
    fdes = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    assert [(t, a) for v, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if v == 0x64df4a0] == [(8, 0x635de30)]
    body, rows = section(1)
    assert section(2) == (body, rows) and len(body) == 143 and len(section(3)[0]) == 159
    assert rows == [dict(offset=i, width=4, type=9, addend=-4, symbol="_rjem_sdallocx") for i in (40,129)]
    for va, parent, owner in ((0x2abefc0,0x2a93cb0,0x2aaf230),(0x2ca2eb0,0x2c82830,0x2c95690)):
        for addr, length in ((va,143),(parent,212),(owner,998)):
            assert fdes[addr]["end"] == addr+length
        for pc, dest in ((owner+192,parent),(owner+784,parent),(parent+199,va)):
            call = read(pc,5)
            print(hex(pc), call.hex(), hex(dest))
            assert call[0] == 232 and pc+5+int.from_bytes(call[1:],"little",signed=True) == dest
        bound = bytearray(body)
        for row in rows:
            off = row["offset"]
            assert body[off:off+4] == bytes(4)
            struct.pack_into("<i", bound, off, 0x64df4a0 - (va+off+4))
        target = read(va,143)
        assert bound == target and fdes[va]["lsda"] is None
        print(hex(va), fdes[va], sha(target), byte_progress.compare(body,target,rows))
        for i in range(len(target)):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            assert corrupt != bound
        assert target[:-1] != bound and target+b"\xcc" != bound


if __name__ == "__main__":
    main()
