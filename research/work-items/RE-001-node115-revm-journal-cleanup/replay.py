"""RE-001 static REVM JournalInner cleanup comparison for #115."""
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

DROP, FREE, PANIC, RESUME, ARC = 0x5be7360, 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64e4fa8
GOT = {FREE: ("_rjem_sdallocx", 0x635de30), PANIC: ("panic_in_cleanup", 0x1680cab),
       ARC: ("9drop_slow", 0x5bde820)}
STATE, TRANSIENT, WARM_MAP = 0x5be7f90, 0x5be7e90, 0x5be8180
LOGS, LOG, WARM, STORAGE, INFO = 0x5be7740, 0x5be7120, 0x5be7830, 0x5be7e60, 0x5be7e00
CASES = {
    DROP: ("JournalInner", 521, 44, [STATE, TRANSIENT, FREE, FREE, FREE, FREE, FREE, WARM_MAP,
                                    FREE, TRANSIENT, LOGS, PANIC, LOG, FREE, FREE, WARM, FREE, RESUME, PANIC]),
    STATE: ("RawTable", 490, 52, [FREE, ARC, ARC, FREE, FREE, RESUME, STORAGE, INFO, RESUME, PANIC]),
    TRANSIENT: ("RawTable", 255, 0, [FREE, FREE]),
    WARM_MAP: ("RawTable", 255, 0, [FREE, FREE]),
    LOGS: ("Vec$LT$alloy_primitives..log..Log", 239, 32, [FREE, FREE, LOG, FREE, RESUME, PANIC]),
    LOG: ("alloy_primitives..log..Log", 57, 0, [FREE]),
    WARM: ("WarmAddresses", 160, 0, [FREE, WARM_MAP, FREE, WARM_MAP]),
    STORAGE: ("HashMap$LT$ruint", 48, 0, [FREE]),
    INFO: ("Box$LT$revm_state..account_info", 95, 12, [ARC, FREE, FREE, RESUME]),
}
LABELS = {DROP: "core::ptr::drop_in_place<revm_context::JournalInner<JournalEntry>>"}


def caller(read, fdes):
    a, site = 0x5be7910, 0x5be7dd1
    assert fdes[a]["end"] == 0x5be7dff and fdes[a]["lsda"] == 0x3fd35c
    assert read(site-8, 9) == bytes.fromhex("488dbc24e0020000e8")
    assert site+5+struct.unpack("<i", read(site+1, 4))[0] == DROP
    assert read(DROP+0x57, 3) == bytes.fromhex("ff5020")
    return dict(start=a, call=site, argument="rsp+0x2e0", destination=DROP,
                bytes=read(site-8, 13).hex())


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
    plt = elf.get_section_by_name(".rela.plt")
    names = elf.get_section(plt["sh_link"])
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    assert [names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
            if r["r_offset"] == slot] == ["_Unwind_Resume"]
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16)
                  for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    assert ledger[DROP] == 0x5be7569 and fdes[DROP]["lsda"] == 0x3fd300
    evidence = caller(read, fdes)
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    objs = [ELFFile(io.BytesIO(path.read_bytes())) for path in
            (out / "obj").glob("journal.journal.*.rcgu.o")]
    symbols = [(o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
               if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]
    matched = {}
    matched[DROP], = [(o, s) for o, s in symbols if "JournalInner" in s.name]
    rows, blob = [], b""
    for a, (hint, length, size, destinations) in CASES.items():
        end = a+length
        assert fdes[a]["end"] == end
        lsda = fdes[a]["lsda"]
        assert bool(lsda) == bool(size)
        obj, sym = matched[a]
        assert hint in sym.name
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
            elif dest in CASES:
                assert k == 4
                if symbol["st_shndx"] == "SHN_UNDEF":
                    pair, = [(o, s) for o, s in symbols if s.name == name]
                else:
                    pair, = [(o, s) for o, s in symbols if o is obj and s["st_shndx"] == symbol["st_shndx"]]
                assert matched.setdefault(dest, pair) == pair
                field["function"] = pair[1].name
            else:
                assert dest == RESUME and k == 4 and name == "_Unwind_Resume"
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
    assert matched[TRANSIENT][1].name != matched[WARM_MAP][1].name
    print("caller", evidence, flush=True)
    return blob, dict(target_sha256=prior.SHA, records=rows[:1], helpers=rows[1:], caller=evidence)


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
        w = dict(id=f"node115-revm-journal-cleanup-{a:x}", component="foundation", target="node115",
                 dependency="rust-core", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO revm-context 41.0.0 JournalInner drop probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, context cleanup call, equal-size compiler symbol",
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
