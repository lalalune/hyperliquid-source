"""Check Alloy's revert reason rendering and the two format tables."""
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

BIN, DOC = HERE / "render.bin", HERE / "records.json"
A, DROP, STR, CHAR, FMT, DEBUG, RESERVE = (0x5bd9580, 0x5bd99a0, 0x5bd8fa0, 0x5bd8e90,
                                           0x5bd9980, 0x5bd8e70, 0x5bdac70)
VT, ERR, MEMCPY = 0x64bed28, 0x64bedb8, 0x64df508
MALLOC, FREE, FAIL = 0x64df480, 0x64df4a0, 0x64df498
RESUME = 0x63f0a50
BODIES = {
    A: (461, "RevertReason", [VT, 0x64dfc00, 0x941828, ERR, 0x64bed58, 0x64df6a0, MALLOC,
                              MEMCPY, RESERVE, 0x45ac3c, MEMCPY, RESERVE, FAIL, FREE, RESUME]),
    DROP: (21, "drop_in_place$LT$alloc..string..String", [FREE]),
    STR: (97, "9write_str", [MEMCPY, RESERVE]),
    CHAR: (259, "10write_char", [RESERVE]),
    FMT: (19, "9write_fmt", [VT, 0x64df6f0]),
    DEBUG: (25, "5ErrorNtB5_5Debug3fmt", [0x941808]),
    RESERVE: (111, "21do_reserve_and_handle", [0x5bdabf0, FAIL, FAIL]),
}
GOT = {0x64dfc00: ("error..Panic", 0x1453330), 0x64df6a0: ("6result13unwrap_failed", 0x1680c30),
       MALLOC: ("_rjem_malloc", 0x6355830), FREE: ("_rjem_sdallocx", 0x635de30),
       FAIL: ("12handle_error", 0x141e264), 0x64df6f0: ("4core3fmt5write", 0x1680500)}


def build(out):
    cmd = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=1",
           "--edition=2021", "-Clto=thin", "-Csave-temps", "-Clinker=true", "--out-dir", out]
    for folder, dep in [("RE-011-node115-evm-identity-batch-6/harness", "alloy-sol-types"),
                        ("RE-001-node115-secp-global-contexts", "tikv-jemallocator")]:
        manifest = HERE.parent / folder / "Cargo.toml"
        target = out / dep
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--manifest-path", manifest, "--target-dir", target, "-j4", "-p", dep], check=True)
        deps = target / "release/deps"
        crate = dep.replace("-", "_")
        lib, = deps.glob(f"lib{crate}-*.rlib")
        cmd += ["-L", f"dependency={deps}", "--extern", f"{crate}={lib}"]
    subprocess.run(cmd + [HERE / "render.rs"], check=True)
    path, = out.glob("render.render.*.rcgu.o")
    return ELFFile(io.BytesIO(path.read_bytes()))


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    elf = ELFFile(io.BytesIO(image))
    dyn = elf.get_section_by_name(".rela.dyn")
    rels = list(struct.iter_unpack("<QQq", dyn.data()))
    links = {a: v for a, k, v in rels if k == 8}
    assert [elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name
            for a, k, v in rels if a == MEMCPY] == ["memcpy"]
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(va, size):
        off, = elf.address_offsets(va, size)
        return image[off:off+size]

    print("Linux x86-64 #115", prior.SHA, flush=True)
    assert fdes[0x5bd84e0]["end"] == 0x5bd866a
    ins = prior.insns(read(0x5bd84e0, 394), 0x5bd84e0)
    assert [i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(A)] == [0x5bd856e]
    print("caller", read(0x5bd8564, 25).hex(), flush=True)
    assert read(0x145334c, 3).hex() == "488d35"
    assert 0x1453353 + struct.unpack("<i", read(0x145334f, 4))[0] == 0x45ab4e
    assert read(0x45ab4e, 7) == b"panic: "
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    plt = elf.get_section_by_name(".rela.plt")
    assert [elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]
    obj = build(out)
    syms = list(obj.get_section_by_name(".symtab").iter_symbols())
    blob, rows = bytearray(), []
    for a, (size, fragment, destinations) in BODIES.items():
        sym, = [s for s in syms if fragment in s.name and s["st_size"] == size]
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sec.data_size == size
        ptr = 0x3fcbd4 if a == A else None
        assert (fdes[a]["end"], fdes[a]["lsda"], fdes[a]["section"]) == (a+size, ptr, ".text")
        lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = lsda.data() if lsda else None
        native = read(ptr, 40) if ptr else None
        raw, body = sec.data(), read(a, size)
        fields = []
        block = obj.get_section_by_name(".rela" + sec.name)
        for r, d in zip(block.iter_relocations(), destinations, strict=True):
            t = syms[r["r_info_sym"]]
            name = t.name or obj.get_section(t["st_shndx"]).name
            kind = r["r_info_type"]
            assert r["r_addend"] == -4
            entry = dict(offset=r["r_offset"], width=4, symbol=name, kind=kind, addend=-4, destination=d)
            if d in GOT:
                token, addr = GOT[d]
                assert kind == 9 and token in name and links[d] == addr
                entry["referent"] = addr
            elif d == MEMCPY:
                assert kind == 9 and name == "memcpy"
            elif d in (RESUME, RESERVE, 0x5bdabf0):
                assert kind == 4 and {RESUME: "_Unwind_Resume", RESERVE: "do_reserve_and_handle",
                                      0x5bdabf0: "finish_grow"}[d] in name
            else:
                assert kind == 2
                source = obj
                if t["st_shndx"] == "SHN_UNDEF":
                    assert d == 0x45ac3c
                    others = [ELFFile(io.BytesIO(p.read_bytes()))
                              for p in out.glob("render.alloy_sol_types-*.rcgu.o")]
                    (source, t), = [(other, sym) for other in others
                                    for sym in other.get_section_by_name(".symtab").iter_symbols()
                                    if sym.name == name and sym["st_shndx"] != "SHN_UNDEF"]
                data = source.get_section(t["st_shndx"])
                pos = t["st_value"]
                if d in (VT, ERR):
                    targets = {24: DEBUG} if d == ERR else {0: DROP, 24: STR, 32: CHAR, 40: FMT}
                    assert data.data() == read(d, 32 if d == ERR else 48)
                    edges = obj.get_section_by_name(".rela" + data.name)
                    assert [e["r_offset"] for e in edges.iter_relocations()] == list(targets)
                    for e in edges.iter_relocations():
                        impl = targets[e["r_offset"]]
                        method = syms[e["r_info_sym"]]
                        section = obj.get_section(method["st_shndx"])
                        assert BODIES[impl][1] in section.name and links[d+e["r_offset"]] == impl
                        assert (e["r_info_type"], e["r_addend"]) == (1, 0)
                    entry["slots"] = targets
                elif d == 0x64bed58:
                    assert links[d] == 0x4313e9 and read(links[d], 75).endswith(b"/library/alloc/src/string.rs")
                    assert read(d, 24) == data.data() and read(d+16, 8) == struct.pack("<II", 2916, 14)
                else:
                    literal = {0x941828: b"a Display implementation returned an error unexpectedly",
                               0x45ac3c: b"<empty>", 0x941808: b"Error"}[d]
                    assert data.data()[pos:pos+len(literal)] == read(d, len(literal)) == literal
                    entry["literal"] = literal.decode()
            fields.append(entry)
        metrics = check(a, raw, fields, table, body, native)
        print(hex(a), hex(a+size), sym.name, sha(raw), flush=True)
        print(metrics, flush=True)
        for off, reason in [(0, "instruction"), (None, "extent")] + [
                (r["offset"], "destination") for r in fields]:
            bad = bytearray(body)
            if off is None:
                bad.pop()
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, table, bad, native)
            except AssertionError as e:
                assert str(e) == reason
            else:
                raise AssertionError(("mutation accepted", off))
        print("rejected opcode, short extent and", len(fields), "destination mutations", flush=True)
        rows.append(dict(start=a, end=a+size, symbol=sym.name, source_offset=len(blob),
                         source_body_sha256=sha(raw), target_body_sha256=sha(body),
                         lsda=ptr, exception_table=table.hex() if table else None,
                         comparison=metrics, relocations=fields))
        blob += raw
    return blob, dict(target_sha256=prior.SHA, records=rows[:1], existing_helpers=rows[1:])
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
        w = dict(id=f"node115-revert-render-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label="alloy-sol-types GenericRevertReason::to_string (0x5bd9580)",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO alloy-sol-types 1.6.1 GenericRevertReason",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, RPC formatter call and two vtables and equal-size compiler symbol",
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
