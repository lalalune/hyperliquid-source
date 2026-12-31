"""RE-001 static comparison of #115 REVM blob gas price formatting."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
DISPLAY, PRICE, DECIMAL, PAD = 0x5be0180, 0x5be3e60, 0x167d430, 0x167e9d0
GOT = {0x64dfa00: ("pad_integral", PAD), 0x64df6f0: ("5write", 0x1680500),
       0x64df620: ("panic_bounds_check", 0x1680cbf), 0x64e1ee0: ("do_count_chars", 0x1681020)}
CASES = {
    DISPLAY: (1427, [
        0x941e90, 0x941f2e, 0x9420fd, 0x942024, 0x5be3d60, 0x449375, 0x64df6f0,
        0x941f14, 0x5be3d60, 0x439138, 0x64df6f0, 0x450da0, 0x5be3d60, 0x43c107,
        0x64df6f0, 0x9420cd, 0x9420a5, 0x941f70, 0x94200b, 0x5be3d60, 0x43a040,
        0x64df6f0, 0x941fcf, 0x941f52, 0x94215d, 0x942046, 0x942074, 0x941f9c,
        0x5be3d60, 0x43d335, 0x64df6f0, 0x452510, 0x5be1c90, 0x44f8f3, 0x64df6f0,
        0x5be3e60, 0x442660, 0x64df6f0, 0x5be3d60, 0x44a055, 0x64df6f0, 0x941fee,
        0x942145, 0x94208b, 0x942069, 0x4575c0, 0x942115, 0x94212d, 0x9420e5,
    ]),
    PRICE: (83, [
        0x167d430, 0x64dfa00,
    ]),
    DECIMAL: (1312, [
        0x46ea12, 0x46ea12, 0x46ea12, 0x46ea12, 0x64078c8, 0x64df620, 0x6407740,
        0x64df620, 0x6407758, 0x64df620, 0x6407770, 0x64df620, 0x6407788, 0x64df620,
    ]),
    PAD: (1265, [
        0x1686260, 0x64e1ee0, 0x455d90, 0x455ff0, 0x46d76c, 0x1686260, 0x1686260,
    ]),
}
LABELS = {PRICE: "core::fmt::Display for &u128 (REVM blob gas prices)"}


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    print("Linux AMD64 node #115", prior.SHA, flush=True)
    with Path("research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        row, = [r for r in csv.DictReader(f, delimiter="\t") if int(r["start_va"], 16) == PRICE]
        assert not row["same_neighbour_attribution_inference"] and int(row["end_va"], 16) == 0x5be3eb3
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for crate in ("revm_context_interface", "core")
            for path in (out / "obj").glob("price."+crate+"-*.rcgu.o")]
    definitions = {s.name: (o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                   if s.name and s["st_size"] and isinstance(s["st_shndx"], int)}
    matched = {}
    matched[DISPLAY], = [k for k in definitions if "InvalidTransaction$u20$as" in k and "Display" in k]
    rows, blob = [], b""
    data = {}
    for a, (length, destinations) in CASES.items():
        end = a+length
        assert fdes[a]["end"] == end and fdes[a]["section"] == ".text"
        lsda, size = fdes[a]["lsda"], 0
        assert not lsda
        obj, sym = definitions[matched[a]]
        syms = obj.get_section_by_name(".symtab")
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a
        assert obj.get_section_by_name(".gcc_except_table." + sym.name) is None
        table = b""
        fields = []
        rels = obj.get_section_by_name(".rela"+sec.name)
        for r, dest in zip(rels.iter_relocations(), destinations, strict=True):
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or obj.get_section(symbol["st_shndx"]).name
            k, off = r["r_info_type"], r["r_offset"]
            assert r["r_addend"] == -4
            field = dict(offset=off, width=4, kind=k, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                expected, target = GOT[dest]
                assert k == 9 and expected in name and links[dest] == target
                field["relative_addend"] = target
                if target == PAD:
                    matched[PAD] = name
            elif dest == PRICE:
                assert off == 0x404 and k == 2 and "Display" in name
                matched[PRICE] = name
            elif dest == DECIMAL:
                assert off == 0x25 and k == 4 and "__fmt_inner" in name
                matched[DECIMAL] = name
            elif dest == 0x1686260:
                assert k == 4 and "write_prefix" in name
            else:
                assert k == 2
                if dest in (0x442660, 0x46ea12):
                    src, item = definitions[name]
                    buf = src.get_section(item["st_shndx"]).data()[item["st_value"]:][:item["st_size"]]
                    assert buf == read(dest, len(buf))
                    if dest == 0x442660:
                        assert off == 0x426 and b"blob gas price (" in buf and b"max fee per blob gas (" in buf
                    else:
                        assert buf == b"".join(f"{i:02d}".encode() for i in range(100))
                    data[hex(dest)] = buf.hex()
            fields.append(field)
        native, exception = read(a, end-a), read(lsda, size) if size else b""
        metrics = check(a, raw, fields, table, native, exception)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", size, flush=True)
        for off, why in [(0, "instruction"), (None, "extent")] + ([(-1, "exception table")] if size else []) + [
                (r["offset"], "destination") for r in fields]:
            bad, bad_table = bytearray(native), bytearray(exception)
            if off is None:
                bad.pop()
            elif off == -1:
                bad_table[4] ^= 1
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_table)
            except AssertionError as e:
                assert str(e) == why
            else:
                raise AssertionError("accepted corruption")
        print("rejected opcode, truncation,", int(bool(size)), "LSDA and", len(fields), "displacements", flush=True)
        rows.append(dict(start=a, end=end, fde=fdes[a]["fde"], source_offset=len(blob),
                         symbol=sym.name, target_body_sha256=sha(native), source_body_sha256=sha(raw),
                         comparison=metrics, relocations=fields, lsda_va=lsda, lsda=table.hex()))
        blob += raw
    assert len(data) == 2
    obj, sym = definitions[matched[DISPLAY]]
    jt = obj.get_section_by_name(".rodata."+sym.name)
    rels = obj.get_section_by_name(".rela"+jt.name)
    assert jt.data() == bytes(33*4) and rels.num_relocations() == 33
    table = 0x941e90
    entries = []
    for i, r in enumerate(rels.iter_relocations()):
        target = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        assert target["st_shndx"] == sym["st_shndx"]
        assert r["r_offset"] == 4*i and r["r_info_type"] == 2
        va = DISPLAY+r["r_addend"]-4*i
        assert table+struct.unpack("<i", read(table+4*i, 4))[0] == va
        assert DISPLAY <= va < DISPLAY+sym["st_size"]
        entries.append(va)
    assert entries[18] == 0x5be0565
    print("jump table", hex(table), len(entries), "entry 18", hex(entries[18]), flush=True)
    assert read(0x5be0588, 5) == bytes.fromhex("4889442420")
    assert read(0x5be0597, 5) == bytes.fromhex("4889442430")
    print("literal and digit table", [(a, len(b)//2) for a, b in data.items()], flush=True)
    return blob, dict(target_sha256=prior.SHA, records=rows[1:2], helpers=rows[:1]+rows[2:], data=data, display_table=entries)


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
        w = dict(id=f"node115-revm-blob-price-{a:x}", component="foundation", target="node115",
                 dependency="rust-core", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO revm-context-interface 41.0.0 Display probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, blob price formatter edge, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
