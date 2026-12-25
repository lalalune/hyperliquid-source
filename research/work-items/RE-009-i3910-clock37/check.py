"""Check two Storage routes to the generated-name clock, without running captured code."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK = Path("research/work-items")
ELF = Path("artifacts/node/115/hl-node")


def check(ok, what):
    if not ok:
        raise ValueError(what)


def days(y):
    # Completed proleptic Gregorian years since 0001-01-01.
    return 365*y + y//4 - y//100 + y//400


def year_limit(raw):
    # At 0x162904b the add and unsigned compare form an interval.
    check(raw[:2] == b"\x81\xc6" and raw[6:8] == b"\x81\xfe" and raw[12:] == b"\x72\xc4",
          "year guard")
    delta, = struct.unpack_from("<i", raw, 2)
    limit, = struct.unpack_from("<i", raw, 8)
    lo, hi = limit-delta, -delta-1
    check((lo, hi) == (-262143, 262142), "supported years")
    return (days(hi)-days(1969))*86400


def main():
    check(sha256(ELF.read_bytes()).hexdigest() == TARGET, "target SHA")
    with ELF.open("rb") as f:
        elf = ELFFile(f)
        sections = {k: (elf.get_section_by_name(k)["sh_addr"], elf.get_section_by_name(k).data())
                    for k in (".text", ".rodata", ".eh_frame")}
        dyn = {a: dest for a, info, dest in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}

    def raw(a, n, sec=".text"):
        base, data = sections[sec]
        off = a-base
        check(0 <= off <= len(data)-n, "outside section")
        return data[off:off+n]

    owners = {}
    for packet in ("generated-name", "time-producer"):
        evidence = json.loads((WORK/f"RE-012-{packet}-115/records.json").read_bytes())
        check(evidence["target_sha256"] == TARGET, "wrong evidence")
        for r in evidence["owners"]:
            pc, end = (int(r[k], 16) for k in ("start", "end"))
            check(sha256(raw(pc, end-pc)).hexdigest() == r["sha256"], "body")
            for what in ("cie", "fde"):
                record = r["unwind"][what]
                chunk = bytes.fromhex(record["raw"])
                check(raw(int(record["va"], 16), len(chunk), ".eh_frame") == chunk, what)
            owners[pc] = end
        for a in evidence["anchors"]:
            pos, span = a["va"], bytes.fromhex(a["raw"])
            sec = ".rodata" if pos < sections[".text"][0] else ".text"
            check(raw(pos, len(span), sec) == span, a["meaning"])
    print("PASS #115", TARGET, len(owners), "distinct prior functions with full bodies and CIE/FDE")

    for site, ptr, dest in [
        (0x446851e, 0x64e09e0, 0x1505a50),
        (0x446878f, None, 0x422f320),
        (0x1505b37, 0x64e09e8, 0x15024a0),
        (0x422f532, 0x64e09e8, 0x15024a0),
        (0x15024cf, 0x64e0978, 0x1501360),
        (0x1501415, 0x64e0990, 0x1629690),
        (0x1501453, 0x64df6e8, 0x141e3a0),
        (0x162969f, None, 0x5c842e0),
        (0x16296cb, None, 0x5c84210),
        (0x1629732, 0x64dfff0, 0x1628f50),
        (0x1629782, 0x64df6a0, 0x1680c30),
        (0x162978f, 0x64df830, 0x1680c10),
    ]:
        op = b"\xff\x15" if ptr else b"\xe8"
        pc = site+len(op)
        check(raw(site, len(op)) == op, "call")
        ref = pc+4+int.from_bytes(raw(pc, 4), "little", signed=True)
        check((ref, dyn[ref] if ptr else ref) == (ptr or dest, dest), "binding")
        print(hex(site), hex(ref), "->", hex(dest))
    check(raw(0x15013fa, 19) == bytes.fromhex("418b4c861048ffc049898610010000894c240c"), "draw")
    check(raw(0x16296d9, 6) == bytes.fromhex("833c2401747e"), "negative duration branch")
    check(raw(0x46c5fb, 29, ".rodata") == b"system time before Unix epoch", "failure literal")
    check(raw(0x1629738, 4) == bytes.fromhex("85c0744c"), "failed packed date branch")
    guard = raw(0x162904b, 14)
    stop = year_limit(guard)
    check(stop == 8_210_266_876_800, "clock upper bound")
    for i in range(len(guard)):
        change = bytearray(guard)
        change[i] ^= 1
        try:
            year_limit(change)
        except ValueError:
            pass
        else:
            raise ValueError("mutated year guard")
    print("PASS draw precedes clock, pre-epoch rejects, first invalid second", stop, "14 guard changes rejected")


if __name__ == "__main__":
    main()
