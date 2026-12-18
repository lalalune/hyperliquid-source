"""Offline comparison of the paired quote and its call through the book reader."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT_VA, SIDE, CONVERT = 0x3C4A9B0, 0x469F430, 0x3C06980
SLOT = 0x64E4EE8
HASH, BY_TOKEN, BY_OUTCOME = 0x47172C0, 0x3ED2180, 0x3ED2280
PAIR_LOC, TOKEN_LOC, MAP_LOC = 0x6476678, 0x64768D8, 0x6493B30
BOUNDS, UNWRAP = 0x64DF620, 0x64DF830
MAP_CALLS = [HASH, BY_TOKEN, HASH, BY_OUTCOME]
EXPECTED = {
    ROOT_VA: MAP_CALLS + [SIDE, SIDE, PAIR_LOC, BOUNDS, MAP_LOC, BOUNDS, MAP_LOC, BOUNDS],
    CONVERT: MAP_CALLS + [TOKEN_LOC, UNWRAP, PAIR_LOC, BOUNDS, MAP_LOC, BOUNDS],
}


def i32(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def frame(data, pos):
    return data[pos:pos+4+i32(data, pos)]


def load(directory):
    for path in sorted(directory.glob("paired.*.rcgu.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if not any(k in sym.name for k in ("5quote17h", "4side17h", "8opposite17h",
                                                   "4hash17h", "12get_index_of17h")):
                    continue
                idx = sym["st_shndx"]
                section = elf.get_section(idx)
                assert sym["st_value"] == 0 and section.data_size == sym["st_size"]
                rel = elf.get_section_by_name(".rela"+section.name)
                assert rel["sh_info"] == idx
                rows = []
                for r in rel.iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                     addend=r["r_addend"], symbol=name))
                pcs = elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                pc, = [r for r in pcs if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                eh = elf.get_section_by_name(".eh_frame").data()
                at = pc["r_offset"]-8
                yield sym.name, (section.data(), rows, frame(eh, at), frame(eh, at+4-i32(eh, at+4)))


def place(va, body, rows, target):
    assert len(target) == len(body)
    placed = bytearray(body)
    for row, dest in zip(rows, EXPECTED[va], strict=True):
        off = row["offset"]
        assert row["addend"] == -4 and body[off:off+4] == bytes(4)
        if dest in MAP_CALLS + [SIDE]:
            role = {HASH: "4hash17h", SIDE: "4side17h"}.get(dest, "12get_index_of17h")
            assert row["kind"] == 4 and role in row["symbol"] and body[off-1] == 0xE8
        elif dest in (BOUNDS, UNWRAP):
            role = "panic_bounds_check" if dest == BOUNDS else "unwrap_failed"
            assert row["kind"] == 9 and role in row["symbol"] and body[off-2:off] == b"\xff\x15"
        else:
            assert row["kind"] == 2 and "anon" in row["symbol"] and body[off-2] == 0x8D
        assert va+off+4+i32(target, off) == dest
        struct.pack_into("<i", placed, off, dest+row["addend"]-va-off)
    return bytes(placed)


def diagnostic(source, target):
    """Check instruction-level residuals without excluding them from the byte counts."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    a, b = (list(md.disasm(data, ROOT_VA)) for data in (source, target))
    assert sum(x.size for x in a) == sum(x.size for x in b) == 613
    diffs = []
    for x, y in zip(a, b, strict=True):
        assert x.address == y.address and x.size == y.size
        if x.bytes == y.bytes:
            continue
        left, right = (f"{i.mnemonic} {i.op_str}" for i in (x, y))
        diffs.append([hex(y.address), left, right])
        if y.address == 0x3C4AB74:
            assert (left, right) == ("test byte ptr [rsp + 0x20], 1", "cmp byte ptr [rsp + 0x20], 1")
        elif y.address == 0x3C4AB79:
            assert (left, right) == ("je 0x3c4ab82", "jne 0x3c4ab82")
        elif 0x3C4ABCC <= y.address < 0x3C4ABD8:
            stores = [i for i in b if 0x3C4ABCC <= i.address < 0x3C4ABD8]
            assert x.bytes == stores[(y.address-0x3C4ABCC)//4-1].bytes
        else:
            assert left.replace("r14", "@").replace("r15", "r14").replace("@", "r15") == right
    return diffs


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha256(image).hexdigest() == DIGEST
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(va, n, section=".text"):
        s = secs[section]
        off = va-s["address"]
        assert 0 <= off <= off+n <= s["size"]
        return image[s["offset"]+off:s["offset"]+off+n]

    rel = secs[".rela.dyn"]
    wanted = {SLOT: CONVERT, 0x64E9620: ROOT_VA, UNWRAP: 0x1680C10, BOUNDS: 0x1680CBF,
              PAIR_LOC: 0x432B6F, TOKEN_LOC: 0x432B6F, MAP_LOC: 0x449CA9}
    actual = [(p, k, a) for p, k, a in struct.iter_unpack("<QQq", read(rel["address"], rel["size"], ".rela.dyn"))
              if p in wanted]
    assert sorted(actual) == sorted((p, 8, a) for p, a in wanted.items())
    for va, line, col in [(PAIR_LOC, 590, 25), (TOKEN_LOC, 119, 33), (MAP_LOC, 762, 26)]:
        n, l, c = struct.unpack("<QII", read(va+8, 16, ".data.rel.ro"))
        suffix = b"indexmap/src/map.rs" if va == MAP_LOC else b"l1/src/spot_meta.rs"
        assert (l, c) == (line, col) and read(wanted[va], n, ".rodata").endswith(suffix)
    edges = {}
    for site, slot in [(0x3C11754, 0x64E9620), (0x469F757, SLOT), (0x469F789, SLOT)]:
        call = read(site, 6)
        assert call[:2] == b"\xff\x15" and site+6+i32(call, 2) == slot
        edges[hex(site)] = call.hex()
    assert read(0x3C1175A, 5).hex() == "807c244801"
    print("RE-004 node #115", DIGEST)
    defs = dict(load(Path(sys.argv[1])))
    records = {}
    support = {}
    for va, needle, size in [(ROOT_VA, "5quote17h", 613), (SIDE, "4side17h", 991),
                             (CONVERT, "8opposite17h", 454)]:
        name, = [n for n in defs if needle in n]
        code, rows, obj, cie = defs[name]
        f = fdes[va]
        assert f["end"] == va+size and f["lsda"] is None
        target = read(va, size)
        linked = frame(image, f["fde"])
        assert i32(obj, 12) == len(code) and i32(linked, 12) == size
        assert frame(image, f["cie"]) == cie
        record = dict(fde=f, symbol=name, source=code.hex(), target=target.hex(), relocations=rows,
                      object_frame=obj.hex(), target_frame=linked.hex(), cie=cie.hex())
        records[hex(va)] = record
        print(hex(va), "STT_FUNC", len(code), "FDE", size)
        gap = f["next_index_upper_bound"]-f["end"]
        assert read(f["end"], gap) == b"\xcc"*gap
        assert f["fde"]+8+i32(linked, 8) == va
        assert f["fde"]+4-i32(linked, 4) == f["cie"]
        if va == SIDE:
            assert len(code) == 927 and len(code) != size
            calls = [r for r in rows if "8opposite17h" in r["symbol"]]
            assert len(calls) == 2 and all(r["kind"] == 9 and r["symbol"] in defs for r in calls)
            continue
        placed = place(va, code, rows, target)
        metrics = compare(code, target, rows)
        record.update(metrics, destinations=[hex(x) for x in EXPECTED[va]])
        assert obj[12:] == linked[12:] + bytes(4 if va == CONVERT else 0)
        print(hex(va), metrics["raw_equal_bytes"], "raw,", len(rows), "references,",
              metrics["non_relocation_bytes"] - metrics["equal_non_relocation_bytes"], "residual bytes")
        if va == ROOT_VA:
            record["residual"] = diagnostic(placed, target)
            assert len(record["residual"]) == 24 and not metrics["relocation_qualified"]
            assert metrics["raw_equal_bytes"] == 543 and metrics["equal_non_relocation_bytes"] == 537
            assert all((tag & 1 == 0) == (tag != 1) for tag in (0, 1))
            assert (3 & 1 == 0) != (3 != 1)
            assert rows[4]["symbol"] == rows[5]["symbol"]
            assert rows[4]["symbol"].removeprefix(".text.") in defs
        else:
            assert placed == target and metrics["relocation_qualified"]
        # Reject changes to every operand and to selected non-reference instructions.
        probes = [r["offset"] for r in rows] + ([0x188, 0x1C4, 0x21F] if va == ROOT_VA
                                               else [0x116, 0x149, 0x178])
        for off in probes:
            changed = bytearray(code)
            changed[off] ^= 1
            try:
                altered = place(va, changed, rows, target)
                if va == ROOT_VA:
                    assert diagnostic(altered, target) == record["residual"]
                else:
                    assert altered == target
            except AssertionError:
                continue
            raise AssertionError(("accepted mutation", hex(va), off))
        record["rejected_mutations"] = probes
        print("CFI and", len(probes), "corruption controls passed")
        for pos, dest in enumerate(MAP_CALLS):
            sym = rows[pos]["symbol"]
            helper, refs, _, _ = defs[sym]
            raw = read(dest, fdes[dest]["end"]-dest)
            result = compare(helper, raw, refs)
            assert result["relocation_qualified"]
            support[sym] = dict(va=hex(dest), relocations=refs, source=helper.hex(),
                                target=raw.hex(), **result)
    print("map support", [(v["va"],v["raw_equal_bytes"]) for v in support.values()])
    report = dict(target_sha256=DIGEST, records=records, support=support, edges=edges, relative=actual)
    data = (json.dumps(report, indent=2)+"\n").encode()
    path = HERE / "census.json"
    if sys.argv[2:] == ["--generate"]:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print("census.json", sha256(data).hexdigest())


if __name__ == "__main__":
    main()
