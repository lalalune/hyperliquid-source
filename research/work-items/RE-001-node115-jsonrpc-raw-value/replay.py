"""RE-001 static RawValue and ErrorObject comparison for #115."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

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
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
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
    if not (memcpy["r_info_type"] == 6 and memcpy["r_addend"] == 0):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy"):
        raise AssertionError()
    site = 0x5bdaa0f
    if not (fdes[0x5bda990]["end"] == 0x5bdaabd):
        raise AssertionError()
    insn, = [i for i in prior.insns(read(0x5bda990, 301), 0x5bda990) if i.address == site]
    if not (insn.mnemonic == "call" and read(site, 1) == b"\xe8"):
        raise AssertionError()
    if not (site + 5 + struct.unpack("<i", read(site+1, 4))[0] == OWN):
        raise AssertionError()
    print("caller", hex(site), read(site, 5).hex(), hex(OWN))
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    if not (all(ledger[a] == CASES[a][1] for a in LABELS)):
        raise AssertionError()
    if not (read(0x43804f, 43) == b"z_forks/reth-rpc-server-types/src/result.rs"):
        raise AssertionError()
    if not (links[0x64bee70] == 0x43804f and read(0x5bdaa39, 3) == b"\x4c\x8d\x05"):
        raise AssertionError()
    if not (0x5bdaa40 + struct.unpack("<i", read(0x5bdaa3c, 4))[0] == 0x64bee70):
        raise AssertionError()
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            (out / "obj").glob("raw_rpc.raw_rpc.*.rcgu.o")]
    matched = {}
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        if not (fdes[a]["end"] == end and fdes[a]["lsda"] == lsda):
            raise AssertionError()
        matched[a], = [(o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                       if hint in s.name and s["st_size"] == end-a and s["st_info"]["type"] == "STT_FUNC"]
    rows, blob = [], b""
    for a, (hint, end, lsda, size, destinations) in CASES.items():
        obj, sym = matched[a]
        syms = obj.get_section_by_name(".symtab")
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a):
            raise AssertionError()
        tab = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = tab.data() if tab else b""
        if not (len(table) == size):
            raise AssertionError()
        rels = obj.get_section_by_name(".rela" + sec.name)
        fields = []
        for r, dest in zip(rels.iter_relocations(), destinations, strict=True):
            symbol = syms.get_symbol(r["r_info_sym"])
            name = symbol.name or obj.get_section(symbol["st_shndx"]).name
            k = r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=k, addend=-4, symbol=name, destination=dest)
            if dest in GOT:
                expected, target = GOT[dest]
                if not (k == 9 and expected in name and links[dest] == target):
                    raise AssertionError()
                field["relative_addend"] = target
            elif dest == COPY:
                if not (k == 9 and name == "memcpy"):
                    raise AssertionError()
                field["dynamic_import"] = name
            elif dest == JUMP:
                if not (k == 2 and name == ".rodata." + sym.name and symbol["st_value"] == 0):
                    raise AssertionError()
            elif dest == RESUME:
                if not (k == 4 and name == "_Unwind_Resume"):
                    raise AssertionError()
            else:
                if not (k == 4 and name.removeprefix(".text.") == matched[dest][1].name):
                    raise AssertionError()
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
                if not (str(e) == why):
                    raise AssertionError()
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
    if not (obj.get_section_by_name(".rodata." + sym.name).data_size == 16):
        raise AssertionError()
    for i, r in enumerate(obj.get_section_by_name(".rela.rodata." + sym.name).iter_relocations()):
        branch = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        if not (branch["st_shndx"] == sym["st_shndx"] and not branch["st_value"]):
            raise AssertionError()
        if not (r["r_info_type"] == 2 and r["r_offset"] == 4*i):
            raise AssertionError()
        entries.append(OWN + r["r_addend"] - 4*i)
    if not (len(entries) == 4 and all(OWN <= x < CASES[OWN][1] for x in entries)):
        raise AssertionError()

    def dispatch(b):
        return [JUMP+d for d in struct.unpack("<4i", b)] == entries

    if not (dispatch(jumps)):
        raise AssertionError()
    for i in range(4):
        bad = bytearray(jumps)
        bad[4*i] ^= 1
        if not (not dispatch(bad)):
            raise AssertionError()
    print("dispatch", [hex(x) for x in entries], "4 mutations rejected")
    return blob, dict(target_sha256=prior.SHA, records=rows[:2], helpers=rows[2:],
                      dispatch_bytes=jumps.hex(), dispatch_targets=entries)


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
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
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
