"""RE-001 #3929, #115 User-keyed nested L1Map MessagePack readers."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
PACKETS = Path("research/work-items")
sys.path[:0] = [str(PACKETS / "RE-001-node115-genesis-account-cleanup"),
                str(PACKETS / "RE-001-node115-runtime-config-rmp")]
from replay import frames, check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
# Caller site, inner stride, any_inner, grow slot, constructor, normal drop, unwind row and Vec.
CASES = {
    0x596b740: (0x4a103f5, 112, 0x48a9930, 0x64e6658, 0x4db27b0, 0x5b4b5d0, 0x594f8b0, 0x59507e0),
    0x5972950: (0x4b96385, 96, 0x4b5f410, 0x64e6840, 0x4db45f0, 0x5b507f0, 0x594ed40, 0x594ff40),
    0x5974670: (0x4ae1255, 16, 0x4ab2710, 0x64e65d8, 0x4db9750, 0x5b4efb0, 0x5948320, 0x594b680),
    0x5976790: (0x4c0ad05, 96, 0x49d1830, 0x64e68c8, 0x4db1680, 0x5b4e320, 0x594fa50, 0x5950a10),
    0x5986210: (0x4a550c5, 112, 0x48e8e20, 0x64e6798, 0x4db6ca0, 0x5b4fdb0, 0x594ec90, 0x594fd50),
}
ROLES = ["_rjem_malloc", "User", "deserialize_newtype_struct", "any_inner", "grow_one",
         "from_unique_rows", "4drop", "_rjem_sdallocx", "duplicate key", "6custom",
         "handle_error", "_rjem_sdallocx", "_Unwind_Resume", "drop_in_place", "panic_in_cleanup",
         "drop_in_place", "_Unwind_Resume", "panic_in_cleanup"]
SLOTS = {"_rjem_malloc": 0x6355830, "grow_one": 0x43bbe90, "handle_error": 0x141e264,
         "_rjem_sdallocx": 0x635de30, "panic_in_cleanup": 0x1680cab}


def objects(out):
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    defs = {}
    for path in sorted((out / "custom65").glob("custom.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and sym["st_size"]:
                defs[sym.name] = (path, obj, sym)
    readers = {}
    for name, (path, obj, sym) in defs.items():
        if "state_map_b..read" not in name or "9visit_map" not in name or sym["st_size"] != 976:
            continue
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and len(sec.data()) == 976
        table = obj.get_section_by_name(".gcc_except_table."+name).data()
        assert len(table) == 60 and not obj.get_section_by_name(".rela.gcc_except_table."+name)
        rel = obj.get_section_by_name(".rela"+sec.name)
        fields = []
        for q, role in zip(rel.iter_relocations(), ROLES, strict=True):
            k, off = q["r_info_type"], q["r_offset"]
            assert q["r_addend"] == -4 and sec.data()[off:off+4] == bytes(4)
            ref = obj.get_section(rel["sh_link"]).get_symbol(q["r_info_sym"])
            label = ref.name or obj.get_section(ref["st_shndx"]).name
            if k == 2:
                assert role in ("User", "duplicate key")
                owner = obj
                if ref["st_shndx"] == "SHN_UNDEF":
                    _, owner, ref = defs[ref.name]
                pos = ref["st_value"]
                assert owner.get_section(ref["st_shndx"]).data()[pos:pos+len(role)] == role.encode()
            else:
                assert role in label and k == (9 if role in SLOTS else 4)
            fields.append(dict(kind=k, width=4, offset=off, symbol=label.partition(".llvm.")[0], role=role, addend=-4))
        row = fields[13]["symbol"]
        assert "keys..User" in row and "state_map_b..map..L1Map" in row
        stride, = [n for n, token in [(16, "u64$C$u64$GT$"), (96, "$u20$11$u5d$"), (112, "$u20$13$u5d$")]
                   if token in row and token in fields[15]["symbol"]]
        assert stride not in readers
        readers[stride] = (path, name, sec.data(), fields, table)
    assert sorted(readers) == [16, 96, 112]
    return readers, defs


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: d for a, k, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"] - a)

    plt = elf.get_section_by_name(".rela.plt")
    names = elf.get_section(plt["sh_link"])
    slot = prior.target(prior.insns(read(0x63f0a50, 6), 0x63f0a50)[0])
    assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
            if r["r_offset"] == slot] == ["_Unwind_Resume"]
    with (PACKETS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    readers, defs = objects(out)
    target_frames = dict(frames(prior.NODE, {(a, a+976) for a in CASES}))
    rows, rejected, blob = [], 0, b""
    for a, (site, stride, inner, grow, ctor, drop, row, vec) in CASES.items():
        fde = fdes[a]
        assert fde["section"] == ".text" and fde["end"] == a+976 == int(ledger[a]["end_va"], 16)
        assert fde["lsda"] == int(ledger[a]["lsda_va"], 16)
        parent, = [p for p, f in fdes.items() if p <= site < f["end"]]
        ins, = [i for i in prior.insns(body(parent), parent) if i.address == site]
        assert ins.mnemonic == "call" and prior.target(ins) == a
        path, name, raw, template, table = readers[stride]
        native, lsda = body(a), read(fde["lsda"], len(table))
        dests = [0x64df480, 0x45a0ec, 0x479cce0, inner, grow, ctor, drop, 0x64df4a0, 0x9385ec,
                 0x4891b10, 0x64df498, 0x64df4a0, 0x63f0a50, row, 0x64df4c0, vec, 0x63f0a50, 0x64df4c0]
        fields = [dict(r, destination=d) for r, d in zip(template, dests, strict=True)]
        for r in fields:
            d, role = r["destination"], r["role"]
            if r["kind"] == 9:
                assert links[d] == SLOTS[role]
                r["pointee"] = links[d]
            elif r["kind"] == 2:
                assert read(d, len(role)) == role.encode()
            elif d != 0x63f0a50:
                assert d in fdes
        ops = [(i.mnemonic, i.op_str) for i in prior.insns(body(drop), drop)]
        required = {16: [("shl", "rsi, 4")], 96: [("shl", "rcx, 5"), ("lea", "rsi, [rcx + rcx*2]")],
                    112: [("imul", "rsi, rcx, 0x70")]}
        assert _strict_all(op in ops for op in required[stride]), ops
        assert ("mov", "r9d, 0x38") in [(i.mnemonic, i.op_str) for i in prior.insns(body(links[grow]), links[grow])]
        metrics = check(a, raw, fields, table, native, lsda)
        cfi = target_frames[a, a+976]
        local = frames(path, {(0, 976)})
        assert len(cfi)>1 and local and all(v == cfi for _, v in local)
        helpers = []
        for j in (2, 3, 4, 5, 6, 9, 13, 15):
            r = fields[j]
            d = r.get("pointee", r["destination"])
            symbol = r["symbol"].removeprefix(".text.")
            if symbol not in defs:
                helpers.append(dict(start=d, role=r["role"], unavailable=True))
                continue
            _, obj, sym = defs[symbol]
            sec = obj.get_section(sym["st_shndx"])
            x, y = sec.data(), body(d)
            assert sym["st_size"] == len(x)
            h = dict(start=d, role=r["role"], source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if len(x) == len(y):
                rel = obj.get_section_by_name(".rela"+sec.name)
                offsets = []
                for q in rel.iter_relocations():
                    assert q["r_info_type"] in (2, 4, 9)
                    offsets.append(q["r_offset"])
                mask = {o+i for o in offsets for i in range(4)}
                h.update(offsets=offsets, differences=[i for i in range(len(y)) if i not in mask and x[i]!=y[i]])
            helpers.append(h)
        print(hex(a), hex(parent), hex(site), stride, metrics["raw_equal_bytes"], "raw",
              metrics["equal_non_relocation_bytes"], "fixed", len(cfi)-1, "CFI rows", len(lsda), "LSDA")
        for i in range(976+len(table)+1):
            bad, broken = bytearray(native), bytearray(lsda)
            if i < 976:
                bad[i] ^= 1
            elif i == 976+len(table):
                bad.pop()
            else:
                broken[i-976] ^= 1
            try:
                check(a, raw, fields, table, bad, broken)
            except AssertionError as e:
                assert str(e) in ("instruction", "extent", "destination", "exception table")
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        rows.append(dict(start=a, end=a+976, fde=fde["fde"], caller=parent, site=site, stride=stride,
                         symbol=name, relocations=fields, lsda=fde["lsda"], lsda_hex=table.hex(), cfi=cfi,
                         source_body_sha256=sha(raw), target_body_sha256=sha(native), source_offset=0,
                         comparison=metrics, helpers=helpers))
        assert not blob or raw == blob
        blob = raw
    print(rejected, "controls rejected, five FDEs, three monomorphizations, one distinct code section")
    return blob, dict(target_sha256=prior.SHA, records=rows)


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and DOC.read_bytes() == record
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-nested-user-map-reader-{a:x}", component="foundation", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"L1Map User nested MessagePack visit_map, inner stride {row['stride']} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO foundation visitor probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, MessagePack reader edges and decoded CFI, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-foundation.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
