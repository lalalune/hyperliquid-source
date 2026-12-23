"""Trace three transient rollback FDEs through the shared zPLR personality."""
import io
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reserve-landing-pads-3918"))
import pads
from pads import data, run, v

CIE, SLOT, ENTRY = 0x103D604, 0x64EFA28, 0x5CAD7B0


def resolve(refs, raw, rela):
    bases = {va + 4 - struct.unpack_from("<I", frame, 4)[0] for va, frame in refs}
    v.require(len(refs) == 3 and len(bases) == 1, "CIE convergence")
    base, = bases
    v.require(raw[:19].hex() == "1c00000000000000017a504c5200017810079b" and
              raw[23:25].hex() == "1b1b", "encoding")
    slot = base + 19 + struct.unpack_from("<i", raw, 19)[0]
    writer, info, address = struct.unpack("<QQq", rela)
    v.require(writer == slot and info == 8, "relative writer")
    return base, slot, address


def trace(elf, rows, key, expected):
    base, slot, fn = expected
    refs = [(int(r[key]["fde"], 16), bytes.fromhex(r[key]["frame"])) for r in rows[:3]]
    raw = data(elf, ".eh_frame", base, 32)
    cell = data(elf, ".data", slot, 8)
    rela, = [r for name in (".rela.dyn", ".rela.plt")
             for r in struct.iter_unpack("<QQq", elf.get_section_by_name(name).data())
             if r[0] == slot]
    record = struct.pack("<QQq", *rela)
    v.require(resolve(refs, raw, record) == expected, "binding")
    rejected = []
    for index in range(6):
        changed = [(a, bytearray(b)) for a, b in refs]
        x, y = bytearray(raw), bytearray(record)
        if index < 3:
            changed[index][1][4] ^= 4
        elif index == 3:
            x[19] ^= 8
        elif index == 4:
            y[8] ^= 1
        else:
            y[16] ^= 1
        try:
            result = resolve(changed, x, y)
        except SystemExit as error:
            rejected.append(str(error))
        else:
            v.require(result != expected, "accepted mutation")
            rejected.append([hex(a) for a in result])
    return dict(fdes=[(hex(a), b[4:8].hex()) for a, b in refs],
                chain=list(map(hex, expected)), cie=raw.hex(), cell=cell.hex(),
                rela=record.hex(), rejected=rejected)


def check(t, path):
    rows = pads.check(t, path)
    linked = ELFFile(io.BytesIO((path / "release" / v.BIN).read_bytes()))
    syms = linked.get_section_by_name(".symtab")
    ref, = syms.get_symbol_by_name("DW.ref.rust_eh_personality")
    fn, = syms.get_symbol_by_name("rust_eh_personality")
    v.require(ref["st_size"] == 8 and fn["st_size"] == len(t.body(ENTRY)) == 1439, "size")
    native = trace(ELFFile(io.BytesIO(t.raw)), rows, "target", (CIE, SLOT, ENTRY))
    local = trace(linked, rows, "linked", (0x24034, ref["st_value"], fn["st_value"]))
    a, b = [bytes.fromhex(x["cie"]) for x in (native, local)]
    diff = [i for i in range(32) if a[i] != b[i]]
    v.require(set(diff) <= set(range(19, 23)) and native["cell"] == local["cell"], "CIE mismatch")
    rebound = bytearray(b)
    struct.pack_into("<i", rebound, 19, SLOT - CIE - 19)
    v.require(rebound == a, "rebound CIE")
    return dict(target=native, linked=local, differences=diff, raw_equal=32-len(diff),
                bound_equal=32, target_body_sha256=v.sha(t.body(ENTRY)))


if __name__ == "__main__":
    run(check)
