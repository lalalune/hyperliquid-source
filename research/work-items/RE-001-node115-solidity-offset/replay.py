"""Check the two Solidity word loads, as_offset, encode_inner and encode_ssse3."""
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

BIN, DOC = HERE / "offset.bin", HERE / "records.json"
A, HEX, SIMD = 0x5bd9750, 0x5bdba90, 0x5bd9eb0
BODIES = {A: (0x5bd97c7, "5utils9as_offset"), HEX: (0x5bdbc04, "const_hex12encode_inner"),
          SIMD: (0x5bd9fef, "const_hex4arch3x8612encode_ssse3")}
GOT = {"12handle_error": (0x64df498, 0x141e264), "_rjem_malloc": (0x64df480, 0x6355830),
       "5CACHE": (0x64dfa60, 0x6500098), "21detect_and_initialize": (0x64dfa68, 0x5cadd50),
       "_rjem_sdallocx": (0x64df4a0, 0x635de30)}


def build(out):
    cmd = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=4",
           "--edition=2021", "-Clto=thin", "-Csave-temps", "-Clinker=true", "--out-dir", out]
    for package, crates in [("b256-display", ["alloy-primitives", "const-hex"]),
                            ("secp-global-contexts", ["tikv-jemallocator"])]:
        manifest = HERE.parent / ("RE-001-node115-" + package) / "Cargo.toml"
        target = out / package
        args = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                "--manifest-path", manifest, "--target-dir", target, "-j4"]
        for name in crates:
            args += ["-p", name]
        subprocess.run(args, check=True)
        deps = target / "release/deps"
        cmd += ["-L", f"dependency={deps}"]
        for name in crates:
            crate = name.replace("-", "_")
            lib, = deps.glob(f"lib{crate}-*.rlib")
            cmd += ["--extern", f"{crate}={lib}"]
    subprocess.run(cmd + [HERE / "offset.rs"], check=True)
    built, shared = {}, {}
    for path in out.glob("offset.offset.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name.startswith("anon.") and sym["st_size"] == 16:
                pos = sym["st_value"]
                shared[sym.name] = obj.get_section(sym["st_shndx"]).data()[pos:pos+16]
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for a, (end, fragment) in BODIES.items():
                if fragment in sym.name:
                    sec = obj.get_section(sym["st_shndx"])
                    if not (a not in built and sym["st_value"] == 0 and sym["st_size"] == sec.data_size == end-a):
                        raise AssertionError()
                    built[a] = obj, sym, sec
    return built, shared


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    links = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(va, size):
        off, = elf.address_offsets(va, size)
        return image[off:off+size]

    print("Linux x86-64 #115", prior.SHA)
    if not (fdes[0x5bd9010]["end"] == 0x5bd9580):
        raise AssertionError()
    calls = [i.address for i in prior.insns(read(0x5bd9010, 1392), 0x5bd9010)
             if i.mnemonic == "call" and i.op_str == hex(A)]
    if not (calls == [0x5bd918b, 0x5bd930d]):
        raise AssertionError()
    for call, test in zip(calls, [0x5bd9198, 0x5bd9322]):
        if not (read(call+5, 8).hex() == "0fb68424e0000000" and read(test, 2) == b"\x3c\x0c"):
            raise AssertionError()
        print(hex(call), read(call, test+2-call).hex())
    resume = 0x63f0a50
    slot = prior.target(prior.insns(read(resume, 6), resume)[0])
    plt = elf.get_section_by_name(".rela.plt")
    if not ([elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    built, shared = build(out)
    blob, rows = bytearray(), []
    for a, (end, _) in BODIES.items():
        obj, sym, sec = built[a]
        ptr = 0x3fccd8 if a == HEX else None
        if not ((fdes[a]["end"], fdes[a]["lsda"], fdes[a]["section"]) == (end, ptr, ".text")):
            raise AssertionError()
        lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = lsda.data() if lsda else None
        native = read(ptr, 24) if ptr else None
        raw, body = sec.data(), read(a, end-a)
        rels = obj.get_section_by_name(".rela" + sec.name)
        syms = obj.get_section(rels["sh_link"])
        fields = []
        for r in rels.iter_relocations():
            off, kind = r["r_offset"], r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            t = syms.get_symbol(r["r_info_sym"])
            name = t.name or obj.get_section(t["st_shndx"]).name
            entry = dict(offset=off, width=4, symbol=name, kind=kind, addend=-4)
            if kind == 9:
                key, = [k for k in GOT if name.endswith(k)]
                d, ref = GOT[key]
                if not (links[d] == ref):
                    raise AssertionError()
                entry["referent"] = ref
            elif kind == 4:
                if name == "_Unwind_Resume":
                    d = resume
                else:
                    d = HEX if a == A else SIMD
                    if not (name.removeprefix(".text.") == built[d][1].name):
                        raise AssertionError()
            else:
                if not (kind == 2):
                    raise AssertionError()
                pos, length = t["st_value"], 14 if a == A else 16
                literal = (shared[name] if t["st_shndx"] == "SHN_UNDEF" else
                           obj.get_section(t["st_shndx"]).data()[pos:pos+length])
                d = {b"offset (usize)": 0x94181a, b"0123456789abcdef": 0x455d40, b"\x0f"*16: 0x4503b0}[literal]
                if not (read(d, length) == literal):
                    raise AssertionError()
                entry["literal_hex"] = literal.hex()
            fields.append(dict(entry, destination=d))
        if not (len(fields) == {A: 2, HEX: 11, SIMD: 4}[a]):
            raise AssertionError()
        if a == A:
            if not ([(r["offset"], r["destination"]) for r in fields] == [(59, HEX), (66, 0x94181a)]):
                raise AssertionError()
        metrics = check(a, raw, fields, table, body, native)
        print(hex(a), hex(end), sym.name, sha(raw))
        print(metrics)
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
                if not (str(e) == reason):
                    raise AssertionError()
            else:
                raise AssertionError(("mutation accepted", off))
        print("rejected opcode, short extent and", len(fields), "destination mutations")
        rows.append(dict(start=a, end=end, symbol=sym.name, source_offset=len(blob),
                         source_body_sha256=sha(raw), target_body_sha256=sha(body),
                         lsda=ptr, exception_table=table.hex() if table else None,
                         comparison=metrics, relocations=fields))
        blob += raw
    return blob, dict(target_sha256=prior.SHA, records=rows[:1], existing_helpers=rows[1:])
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
        w = dict(id=f"node115-solidity-offset-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label="alloy-sol-types as_offset (0x5bd9750, error layout probe)",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO alloy-sol-types 1.6.1 utils.rs and error layout probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, two word reads with tag checks and equal-size compiler symbol",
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
