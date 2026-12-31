"""Static comparison of the SpotMeta cleanup reached from SpotClearinghouse."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ema", "research/work-items/RE-007-risk-oracle-ema/verify.py")
ema = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ema)
elf, need = ema.elf, ema.need
RAW = b"/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2/src/raw/mod.rs"
LOC = {0x647a820: struct.pack("<QQII", 0, len(RAW), 2489, 9),
       0x647a910: struct.pack("<QQII", 0, len(RAW), 169, 43)}
ema.INNER = {va: (0, 0x43b901, RAW) for va in LOC}
ema.DATA = LOC
VA, FREE = 0x30266a0, 0x64df4a0
PINS = [
    FREE, 0x3d8e1f0, FREE, FREE, 0x390cf80, FREE, FREE, 0x3908620, 0x392f8e0, FREE,
    FREE, 0x3904b80, FREE, 0x3904b80, FREE, 0x39094e0, 0x392f8e0, FREE, 0x3907b70,
    0x302fa40, 0x3931530, 0x4590550, FREE, FREE, FREE, FREE, FREE, 0x647a820,
    0x647a910, 0x64df520, FREE, 0x3002850, 0x63f0a50, 0x3d8e1f0, FREE, 0x3033710,
    FREE, 0x300bd00, 0x392f8e0, 0x3032670, 0x3032300, 0x392f8e0, 0x3002b40,
    0x302fa40, 0x3001c20, 0x3032200, 0x63f0a50, 0x64df4c0, 0x64df4c0,
]
ema.EXPECTED = {VA: PINS}


def callers(t):
    packet = Path("research/work-items/RE-007-risk-spot-clearinghouse-dispatch/records.json")
    parents = json.loads(packet.read_bytes())
    for start, sites in [(0x31b5450, [0x9ef, 0x22ca, 0x2794, 0x3793, 0x3e66, 0x40af, 0x43d6]),
                         (0x30306c0, [0x16])]:
        body = t.read(start, t.fde_extent(start))
        entry = parents[hex(start)]
        need(entry["target_body_sha256"] == elf.sha(body), "caller")
        edges = [r for r in entry["relocations"] if r["resolved"] == hex(VA)]
        for i, r in zip(sites, edges, strict=True):
            need(i == r["offset"] and "spot_evm..SpotMeta" in r["symbol"] and
                 r["kind"] == 4 and body[i-1] in (0xe8, 0xe9) and
                 body[i:i+4] == struct.pack("<i", VA-start-i-4), "xref")
            print("caller", hex(start), len(body), elf.sha(body), hex(start+i-1), body[i-1:i+4].hex())


def find(directory):
    units = ema.definitions(directory)
    sym, = [s for s in units if "drop_in_place$LT$state..spot_evm..SpotMeta$GT$17h" in s]
    (code, rows, path), = units[sym]
    return units, sym, code, rows, path


def helpers(t, units, rows, path):
    seen = set()
    for r, dest in zip(rows, PINS, strict=True):
        if r["kind"] != 4 or dest in seen or dest == 0x63f0a50:
            continue
        seen.add(dest)
        raw = t.read(dest, t.fde_extent(dest))
        code, rel, owner = ema.pick(units, ema.name(r), path)
        same = len(code) == len(raw) and not elf.bp.compare(code, raw, elf.strip(rel))[
            "non_relocation_difference_offsets"]
        print("child", hex(dest), len(code), len(raw), elf.sha(code), elf.sha(raw), same)


def compare(t, node, ptr, directory):
    units, sym, code, rows, path = find(directory)
    raw = t.read(VA, t.fde_extent(VA))
    need(len(raw) == len(code) == 1994, "extent")
    result = elf.bp.compare(code, raw, elf.strip(rows))
    need(result["relocation_qualified"], "text")
    print(hex(VA), len(code), "raw", result["raw_equal_bytes"], "outside",
          result["equal_non_relocation_bytes"], "fields", len(rows))
    print("source", code.hex())
    print("target", raw.hex())
    ema.unwind(node, path, sym, VA)
    ema.controls(t, code, rows, VA, raw)
    ema.check_data(t, ptr, path, sym, rows, PINS)
    helpers(t, units, rows, path)
    for r, addr in zip(rows, PINS, strict=True):
        r["resolved"] = hex(addr)
        print("RELA", hex(VA+r["offset"]), r["kind"], r["addend"], hex(addr))
    return code, dict(start=VA, end=VA+len(raw), target="node115", sha256=elf.TARGET_SHA256,
                      symbol=sym, relocations=rows, source_body_sha256=elf.sha(code), source_offset=0,
                      target_body_sha256=elf.sha(raw), **result)


def main(root, write):
    t, node = elf.Target(), ema.uw.load_target()
    print("node #115", elf.TARGET_SHA256, "pyelftools", ema.elftools.__version__)
    callers(t)
    sec = t.secs[".rela.dyn"]
    ptr = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in ema.GOT.items():
        need(ptr[slot] == dest, "GOT")
        print("GOT", hex(slot), hex(dest))
    need(elf.rodata(t, 0x63f0a50, 6) == bytes.fromhex("ff2522d70f00"), "unwind stub")
    first, second = [compare(t, node, ptr, root / v) for v in "ab"]
    need(first == second, "repeat")
    code, row = first
    _, _, bare, rel, _ = find(root/"control")
    offsets = [i for i, (x, y) in enumerate(zip(code, bare, strict=True)) if x != y]
    need(offsets == [73, 102, 1785, 1814], "stride positions")
    for i in offsets:
        need(code[i:i+4] == struct.pack("<I", 344) and bare[i:i+4] == struct.pack("<I", 336), "stride")
    print("plain", len(bare), len(rel), offsets, bare.hex())
    _, _, low, rel, _ = find(root/"low")
    need(len(low) == 1818 and len(rel) == 49, "low import limit")
    print("low", len(low), len(rel), low.hex())
    data, info = HERE/"bodies.bin", HERE/"records.json"
    if write:
        data.write_bytes(code)
        info.write_text(json.dumps({"records": [row]}, indent=2, sort_keys=True)+"\n")
    need(data.read_bytes() == code and ema.stable(json.loads(info.read_bytes())["records"]) ==
         ema.stable([row]), "archive")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
