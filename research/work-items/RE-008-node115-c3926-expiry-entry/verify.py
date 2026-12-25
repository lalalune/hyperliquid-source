"""RE-008 #3926. `Entry::or_insert_with` of the peer expiry map, 0x4da74b0, as a whole #115 FDE.

Uses the checks of the peer supervisor packet with the tables below: stored body, two clean offline builds, corruptions of
the body, operands and constants, and source edits that must not match. --write refreshes the stored files.
Nothing captured or built is run.
"""
import importlib.util
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("peer_supervisor", HERE.parent / "RE-008-node115-c3926-peer-supervisor/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

ENTRY, ONCE = 0x649cc08, 0x63fe278  # source locations
MAX, SECONDS = 0x4679d0, 0x458cd8
base.HERE = HERE
base.FUNCTIONS = base.tcp.FUNCTIONS = [(0x4da74b0, 671, "expiry entry", r"^_ZN2bl6l1_map18Entry.*14or_insert_with")]
base.LOCATIONS = base.tcp.LOCATIONS = {
    ENTRY: ("base/src/l1_map/entry.rs", 64, 17),
    ONCE: ("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs", 219, 20),
}
base.TEMPLATES = {0x9171a2: (b"Out of bounds access",)}
base.NAMED = [(re.compile(pattern), address) for pattern, address in (
    (r"ARGUMENTS", 0x64f01c0), (r"21duration_from_seconds", 0x64e0f70), (r"22overflowing_add_signed", 0x64e0f78),
    (r"9NaiveDate8add_days", 0x64e0aa0), (r"btree.*VacantEntry.*12insert_entry", 0x51ec970), (r"VecDeque.*10insert_mut", 0x57ea050),
    (r"13expect_failed", 0x64df770), (r"Once4call", 0x64df9f0),
    (r"^external constant #1$", MAX), (r"^external constant #2$", base.VTABLE), (r"^external constant #3$", ONCE),
)]
LU, NODE = "lu/lib.rs", "node/lib.rs"
DELTA = "TimeDelta::nanoseconds(duration_from_seconds(by).as_nanos().try_into().unwrap_or(i64::MAX))"
base.CONTROLS = {
    "the later time returned directly": [(LU, "(mut time: NaiveDateTime", "(time: NaiveDateTime"), (LU, "    time = later(&time, by);\n    time\n", "    later(&time, by)\n")],
    "the duration bound to a name": [(LU, f"    time.checked_add_signed({DELTA})", f"    let by = {DELTA};\n    time.checked_add_signed(by)")],
    "the clock passed by reference": [(NODE, "lu::after(*now, 30.0)", "lu::later(now, 30.0)")],
    "another interval": [(NODE, "lu::after(*now, 30.0)", "lu::after(*now, 31.0)")],
}


def frame(section, at):
    """The FDE at an offset and its CIE."""
    record = lambda pos: section[pos:pos + 4 + int.from_bytes(section[pos:pos + 4], "little")]
    fde = record(at)
    return fde, record(at + 4 - int.from_bytes(fde[4:8], "little"))


def object_frame(elf, symbol):
    """Unwind record of a compiled function without an exception table."""
    rel = elf.get_section_by_name(".rela.eh_frame")
    table = elf.get_section(rel["sh_link"])
    at, = [r["r_offset"] - 8 for r in rel.iter_relocations() if table.get_symbol(r["r_info_sym"])["st_shndx"] == symbol["st_shndx"]]
    fde, cie = frame(elf.get_section_by_name(".eh_frame").data(), at)
    base.require(elf.get_section_by_name(".gcc_except_table." + symbol.name) is None, "no exception table")
    return dict(fde_hex=(fde[:4] + bytes(4) + fde[8:]).hex(), cie_hex=cie.hex(), lsda_hex="")


def frame_record(blob, elf, native, built):
    """Equal CIE and FDE. The function's address and the offset to the CIE are the only fields left out."""
    fde, cie = frame(blob, native["fde"])
    ours = bytes.fromhex(built["fde_hex"])
    base.require(not native["lsda"] and cie[8:12] == b"\x01zR\0" and cie == bytes.fromhex(built["cie_hex"]), "CIE without LSDA")
    base.require(fde[:4] == ours[:4] and fde[12:] == ours[12:] and fde[16] == 0, "FDE")
    return built | dict(target_fde_hex=fde.hex())


def main():
    base.unwind = base.unwind | dict(object_unwind=object_frame)
    base.unwind_record = frame_record
    nat = base.Native()
    # Data that the model takes from other crates: chrono's last time, 262142-12-31T23:59:59.999999999, and the interval.
    date, seconds, nanos = struct.unpack("<iII", nat.im.read(MAX, 12))
    base.require((date >> 13, date >> 4 & 0x1ff, seconds, nanos) == (262142, 365, 86399, 999_999_999), "last time")
    base.require(struct.unpack("<d", nat.im.read(SECONDS, 8)) == (30.0,), "interval")
    base.main()


if __name__ == "__main__":
    main()
