"""RE-001 static RawValue and ErrorObject comparison for #115."""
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
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
RAW, OWN, DROP, RESERVE, GROW = 0x5bda160, 0x5bdbdd0, 0x5bdd700, 0x5bdac70, 0x5bdabf0
JUMP, COPY, RESUME = 0x941af8, 0x64df508, 0x63f0a50
MALLOC, REALLOC, FREE, ERROR = 0x64df480, 0x64df588, 0x64df4a0, 0x64df498
GOT = {MALLOC: ("_rjem_malloc", 0x6355830), REALLOC: ("_rjem_realloc", 0x635a7a0),
       FREE: ("_rjem_sdallocx", 0x635de30), ERROR: ("handle_error", 0x141e264)}
CASES = {
    RAW: ("serde_json3raw12to_raw_value", 0x5bda2c3, 0x3fcc28, 28,
          [MALLOC, COPY, REALLOC, ERROR, FREE, RESERVE, COPY, ERROR, FREE, RESUME]),
    OWN: ("jsonrpsee_types5error11ErrorObject5owned", 0x5bdbf2f, 0x3fccf0, 16,
          [RAW, DROP, FREE, JUMP, RESUME, FREE, FREE, RESUME]),
    DROP: ("drop_in_place$LT$core..result..Result$LT$alloc..boxed..Box$LT$serde_json..raw..RawValue",
           0x5bdd825, 0x3fce84, 16, [FREE]*5 + [RESUME]),
    RESERVE: ("do_reserve_and_handle", 0x5bdacdf, None, 0, [GROW, ERROR, ERROR]),
    GROW: ("finish_grow", 0x5bdac68, None, 0, [REALLOC, MALLOC]),
}
LABELS = {RAW: "serde_json to_raw_value for boxed RawValue",
          OWN: "jsonrpsee-types ErrorObject::owned, String and boxed RawValue"}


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
    print("Linux AMD64 node #115", prior.SHA)
    memcpy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_offset"] == COPY]
    assert memcpy["r_info_type"] == 6 and memcpy["r_addend"] == 0
    assert elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy"
    site = 0x5bdaa0f
    assert fdes[0x5bda990]["end"] == 0x5bdaabd
    insn, = [i for i in prior.insns(read(0x5bda990, 301), 0x5bda990) if i.address == site]
    assert insn.mnemonic == "call" and read(site, 1) == b"\xe8"
    assert site + 5 + struct.unpack("<i", read(site+1, 4))[0] == OWN
    print("caller", hex(site), read(site, 5).hex(), hex(OWN))
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    assert _strict_all(ledger[a] == CASES[a][1] for a in LABELS)
    assert read(0x43804f, 43) == b"z_forks/reth-rpc-server-types/src/result.rs"
    assert links[0x64bee70] == 0x43804f and read(0x5bdaa39, 3) == b"\x4c\x8d\x05"
    assert 0x5bdaa40 + struct.unpack("<i", read(0x5bdaa3c, 4))[0] == 0x64bee70
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            (out / "obj").glob("raw_rpc.raw_rpc.*.rcgu.o")]
    matched = {}
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        assert fdes[a]["end"] == end and fdes[a]["lsda"] == lsda
        matched[a], = [(o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                       if hint in s.name and s["st_size"] == end-a and s["st_info"]["type"] == "STT_FUNC"]
    rows, blob = [], b""
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        obj, sym = matched[a]
        syms = obj.get_section_by_name(".symtab")
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a
        tab = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = tab.data() if tab else b""
        assert len(table) == size
        rels = obj.get_section_by_name(".rela" + sec.name)
        fields = []
        for r, dest in zip(rels.iter_relocations(), destinations, strict=True):
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or obj.get_section(symbol["st_shndx"]).name
            k = r["r_info_type"]
            assert r["r_addend"] == -4
            field = dict(offset=r["r_offset"], width=4, kind=k, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                expected, target = GOT[dest]
                assert k == 9 and expected in name and links[dest] == target
                field["relative_addend"] = target
            elif dest == COPY:
                assert k == 9 and name == "memcpy"
                field["dynamic_import"] = name
            elif dest == JUMP:
                assert k == 2 and name == ".rodata." + sym.name and symbol["st_value"] == 0
            elif dest == RESUME:
                assert k == 4 and name == "_Unwind_Resume"
            else:
                assert k == 4 and name.removeprefix(".text.") == matched[dest][1].name
            fields.append(field)
        native, exception = read(a, end-a), read(lsda, size) if size else b""
        metrics = check(a, raw, fields, table, native, exception)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", size)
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
        print("rejected opcode, truncation,", int(bool(size)), "LSDA and", len(fields), "displacements")
        rows.append(dict(start=a, end=end, fde=fdes[a]["fde"], source_offset=len(blob),
                         symbol=sym.name, target_body_sha256=sha(native), source_body_sha256=sha(raw),
                         comparison=metrics, relocations=fields, lsda_va=lsda, lsda=table.hex()))
        blob += raw
    obj, sym = matched[OWN]
    entries = []
    jumps = read(JUMP, 16)
    assert obj.get_section_by_name(".rodata." + sym.name).data_size == 16
    for i, r in enumerate(obj.get_section_by_name(".rela.rodata." + sym.name).iter_relocations()):
        branch = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        assert branch["st_shndx"] == sym["st_shndx"] and not branch["st_value"]
        assert r["r_info_type"] == 2 and r["r_offset"] == 4*i
        entries.append(OWN + r["r_addend"] - 4*i)
    assert len(entries) == 4 and all(OWN <= x < CASES[OWN][1] for x in entries)

    def dispatch(b):
        return [JUMP+d for d in struct.unpack("<4i", b)] == entries

    assert dispatch(jumps)
    for i in range(4):
        bad = bytearray(jumps)
        bad[4*i] ^= 1
        assert not dispatch(bad)
    print("dispatch", [hex(x) for x in entries], "4 mutations rejected")
    return blob, dict(target_sha256=prior.SHA, records=rows[:2], helpers=rows[2:],
                      dispatch_bytes=jumps.hex(), dispatch_targets=entries)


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
        w = dict(id=f"node115-jsonrpc-raw-value-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO jsonrpsee-types 0.26.1 and serde_json 1.0.154",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, direct calls, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
