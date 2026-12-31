"""Check Rust Vec::retain, its row drop and fork-name data on #115."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import prior, sha, fde_extents, compile_objects, check, load, upsert_windows, RESUME

START, DROP, INSERT = 0x5bcf360, 0x5bcf0e0, 0x5bd51a0
LENGTH, PTR, FREE = 0x940ab8, 0x64be498, 0x64df4a0
DATA, DOC = HERE / "retain.bin", HERE / "comparison.json"


def object_names(lib, lengths, pointers):
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        table = obj.get_section_by_name(".rela" + pointers)
        if table is None:
            continue
        symbols = obj.get_section(table["sh_link"])
        sizes = obj.get_section_by_name(lengths).data()
        assert obj.get_section_by_name(pointers).data_size == len(sizes) == 200
        names = []
        for i, (rel, n) in enumerate(zip(table.iter_relocations(), struct.unpack("<25Q", sizes), strict=True)):
            assert rel["r_offset"] == i*8 and rel["r_info_type"] == 1
            sym = symbols.get_symbol(rel["r_info_sym"])
            start = sym["st_value"] + rel["r_addend"]
            name = obj.get_section(sym["st_shndx"]).data()[start:start+n]
            assert len(name) == n
            names.append(name)
        return names
    raise AssertionError("missing switch table")


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    assert fdes[INSERT]["end"] == 0x5bd5668
    calls = {i.address: i for i in prior.insns(body(INSERT), INSERT) if i.mnemonic == "call"}
    assert prior.target(calls[0x5bd51c2]) == START and prior.target(calls[0x5bd51f5]) == 0x5bd18f0
    dyn = elf.get_section_by_name(".rela.dyn")
    got = {a: v for a, t, v in struct.iter_unpack("<QQq", dyn.data()) if t == 8}
    assert got[FREE] == 0x635de30
    assert got[0x64be690+48] == 0x5bd4370 and got[0x64be970+48] == 0x144dcd0
    resume = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    for sec, kind, imports in [(dyn, 6, {0x64df9f8: "bcmp", 0x64df568: "memmove"}),
                               (elf.get_section_by_name(".rela.plt"), 7, {resume: "_Unwind_Resume"})]:
        symbols = elf.get_section(sec["sh_link"])
        assert {a: symbols.get_symbol(t >> 32).name for a, t, _ in struct.iter_unpack("<QQq", sec.data())
                if a in imports and (t & 0xffffffff) == kind} == imports

    compiled = compile_objects(out, HERE / "keep.rs", ("tikv_jemallocator",))
    key, = [s for s in compiled if "6retain17" in s]
    helper = compiled[key][1][3]["symbol"].removeprefix(".text.")
    assert "drop_in_place" in helper and "keep..Named" in helper
    free, resume = (9, "_rjem_sdallocx", FREE), (4, "_Unwind_Resume", RESUME)
    pointers = (2, ".data.rel.ro..Lswitch.table.", PTR)
    expected = [(2, ".rodata..Lswitch.table.", LENGTH), (9, "bcmp", 0x64df9f8), pointers,
                (4, ".text." + helper, DROP), pointers, free, free, (9, "memmove", 0x64df568), resume]
    records = []
    for a, end, ptr, size, symbol, refs in [
            (START, 0x5bcf583, 0x3fc6dc, 40, key, expected),
            (DROP, 0x5bcf162, 0x3fc690, 12, helper, [free, free, resume])]:
        f = fdes[a]
        assert (f["section"], f["end"], f["lsda"]) == (".text", end, ptr)
        raw, fields, table = compiled[symbol]
        assert len(table) == size
        for r, (kind, name, dest) in zip(fields, refs, strict=True):
            assert r["kind"] == kind and r["addend"] == -4
            assert r["symbol"].startswith(name) if kind == 2 else r["symbol"] == name
            assert raw[r["offset"]:r["offset"]+4] == bytes(4)
            r["destination"] = dest
        native, lsda = body(a), read(ptr, size)
        metrics = check(a, raw, fields, table, native, lsda)
        print(hex(a), hex(end), sha(raw), metrics, "LSDA", hex(ptr), size, flush=True)
        for off, reason in [(0, "instruction"), (fields[0]["offset"], "destination"),
                            (None, "extent"), (None, "exception table")]:
            bad, bad_table = bytearray(native), bytearray(lsda)
            if off is not None:
                bad[off] ^= 1
            elif reason == "extent":
                bad.pop()
            else:
                bad_table[4] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_table)
            except AssertionError as e:
                assert str(e) == reason
                print("rejected", reason, off, flush=True)
            else:
                raise AssertionError("accepted corruption")
        records.append(dict(start=a, end=end, symbol=symbol, source_body_sha256=sha(raw),
                            target_body_sha256=sha(native), comparison=metrics, relocations=fields,
                            lsda_va=ptr, lsda=lsda.hex()))
    raw, fields, _ = compiled[key]
    assert fields[2]["symbol"] == fields[4]["symbol"]
    names = object_names(out / "libkeep.rlib", fields[0]["symbol"], fields[2]["symbol"])
    for lens, ptrs in [(LENGTH, PTR), (0x940c50, 0x64be9c8), (0x940b88, 0x64be870), (0x45a5d0, 0x63f5e08)]:
        native = [read(got[ptrs+8*i], n) for i, n in enumerate(struct.unpack("<25Q", read(lens, 200)))]
        assert native == names
        print(hex(lens), hex(ptrs), len(names), "names agree", flush=True)
    print(prior.SHA, " ".join(n.decode() for n in names), flush=True)
    return raw, dict(target_sha256=prior.SHA, caller=INSERT, site=0x5bd51c2, window=records[0],
                     uncredited_row_drop=records[1], names=[dict(name=n.decode(), va=got[PTR+8*i])
                                                         for i, n in enumerate(names)])


def main():
    action, directory = sys.argv[1:]
    assert action in ("--record", "--register", "--check")
    blob, doc = run(Path(directory))
    artifact = (json.dumps(doc, indent=2)+"\n").encode()
    if action == "--record":
        DATA.write_bytes(blob)
        DOC.write_bytes(artifact)
        return
    assert DATA.read_bytes() == blob and DOC.read_bytes() == artifact
    pins = {str(DATA): sha(blob), str(DOC): sha(artifact)}
    current = load()
    r = doc["window"]
    w = dict(id="node115-reth-retain-5bcf360", label="alloc::vec::Vec::retain excluding equal hardfork names (0x5bcf360)",
             component="foundation", dependency="rust-alloc", target="node115", start=START, end=r["end"],
             target_body_sha256=r["target_body_sha256"], evidence=str(DOC),
             source=dict(path=str(DATA), encoding="binary", offset=0, length=len(blob), body_sha256=sha(blob)),
             source_kind="Rust 1.95.0 Vec::retain over boxed fork and condition layout",
             boundary_basis="Complete #115 FDE, equal-size symbol and matching LSDA",
             relocations=dict(path=str(DOC), pointer=["window", "relocations"]))
    hits = [v for v in current["windows"] if v["target"] == "node115" and v["start"] < r["end"] and START < v["end"]]
    if action == "--register":
        assert hits in ([], [w]), hits
        upsert_windows([w], shard="research/byte-windows/dep-rust-alloc-02.json", evidence=pins)
    else:
        assert hits == [w] and pins.items() <= current["evidence_sha256"].items()


if __name__ == "__main__":
    main()
