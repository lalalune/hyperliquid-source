"""Compare the Alloy revert decoder, word loads, UTF-8 conversion and error helpers."""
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

CONTROL = "--control" in sys.argv
INPUT = HERE / "control" if CONTROL else HERE
BIN, DOC = INPUT / "decode.bin", INPUT / "records.json"
A, HEX, SIMD = 0x5bd9750, 0x5bdba90, 0x5bd9eb0
DECODE, DROP, TEXT = 0x5bd9010, 0x5bd99c0, 0x5bdafe0
BODIES = {DECODE: (0x5bd9580, "RevertReason$LT$T$GT$6decode"),
          TEXT: (0x5bdb07a, "10detokenize"), DROP: (0x5bd9a95, "alloy_sol_types..errors..Error"),
          A: (0x5bd97c7, "5utils9as_offset"), HEX: (0x5bdbc04, "const_hex12encode_inner"),
          SIMD: (0x5bd9fef, "const_hex4arch3x8612encode_ssse3")}
GOT = {"9from_utf8": (0x64dfca8, 0x16815e0), "15from_utf8_lossy": (0x64df640, 0x141ca00),
       "12handle_error": (0x64df498, 0x141e264), "_rjem_malloc": (0x64df480, 0x6355830),
       "5CACHE": (0x64dfa60, 0x6500098), "21detect_and_initialize": (0x64dfa68, 0x5cadd50),
       "_rjem_sdallocx": (0x64df4a0, 0x635de30)}


def build(out):
    batch = HERE.parent / "RE-011-node115-evm-identity-batch-6/harness"
    alloc = HERE.parent / "RE-001-node115-secp-global-contexts"

    def deps(folder, name, *packages):
        target = out / name
        cmd = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j4",
               "--manifest-path", folder / "Cargo.toml", "--target-dir", target]
        for package in packages:
            cmd += ["-p", package]
        subprocess.run(cmd, check=True)
        return target / "release/deps"

    d = deps(INPUT, "primitive", "alloy-primitives", "const-hex")
    m = deps(batch, "macro", "alloy-sol-macro")
    j = deps(alloc, "allocator", "tikv-jemallocator")
    primitives, = d.glob("liballoy_primitives-*.rlib")
    macro, = m.glob("liballoy_sol_macro-*.so")
    allocator, = j.glob("libtikv_jemallocator-*.rlib")
    sol = batch / "vendor/alloy-sol-types-1.6.1"
    archive = out / "liballoy_sol_types.rlib"
    rust = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes"]
    subprocess.run(rust + ["-Cembed-bitcode=yes", "--edition=2024", "--crate-name", "alloy_sol_types",
                           "--crate-type", "rlib", "-L", f"dependency={d}",
                           "--extern", f"alloy_primitives={primitives}", "--extern", f"alloy_sol_macro={macro}",
                           sol / "src/lib.rs", "-o", archive], check=True)
    subprocess.run(rust + ["-Ccodegen-units=16", "--edition=2021", "-Clto=thin", "-Csave-temps",
                           "-Clinker=true", "--out-dir", out, "-L", f"dependency={d}", "-L", f"dependency={m}",
                           "-L", f"dependency={j}", "--extern", f"tikv_jemallocator={allocator}",
                           "--extern", f"alloy_sol_types={archive}", HERE / "reason.rs"], check=True)
    built, shared = {}, {}
    for path in out.glob("reason.reason.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name.startswith("anon.") and sym["st_size"] == 16:
                pos = sym["st_value"]
                shared[sym.name] = obj.get_section(sym["st_shndx"]).data()[pos:pos+16]
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for a, (end, fragment) in BODIES.items():
                if fragment in sym.name and sym["st_size"] == end-a:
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
    if not (fdes[0x5bd84e0]["end"] == 0x5bd866a):
        raise AssertionError()
    if not ([i.address for i in prior.insns(read(0x5bd84e0, 394), 0x5bd84e0)
            if i.mnemonic == "call" and i.op_str == hex(DECODE)] == [0x5bd8526]):
        raise AssertionError()
    if not (read(0x5bd852b, 5) == bytes.fromhex("837c246003")):
        raise AssertionError()
    dyn = elf.get_section_by_name(".rela.dyn")
    if not ([elf.get_section(dyn["sh_link"]).get_symbol(k >> 32).name
            for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a == 0x64df508] == ["memcpy"]):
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
        ptr = {HEX: 0x3fccd8, DROP: 0x3fcbfc}.get(a)
        if not ((fdes[a]["end"], fdes[a]["lsda"], fdes[a]["section"]) == (end, ptr, ".text")):
            raise AssertionError()
        lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
        table = lsda.data() if lsda else None
        native = read(ptr, 24 if a == HEX else 16) if ptr else None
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
            if name == "memcpy":
                if not (kind == 9):
                    raise AssertionError()
                d = 0x64df508
            elif kind == 9:
                key, = [k for k in GOT if name.endswith(k)]
                d, ref = GOT[key]
                if not (links[d] == ref):
                    raise AssertionError()
                entry["referent"] = ref
            elif kind == 4:
                if name == "_Unwind_Resume":
                    d = resume
                else:
                    d, = [start for start, (_, dest, _) in built.items()
                          if name.removeprefix(".text.") == dest.name]
            else:
                if not (kind == 2):
                    raise AssertionError()
                pos, length = t["st_value"], {A: 14, DECODE: {0x1bf: 20, 0x546: 13}.get(off)}.get(a, 16)
                literal = (shared[name] if t["st_shndx"] == "SHN_UNDEF" else
                           obj.get_section(t["st_shndx"]).data()[pos:pos+length])
                d = {b"GenericContractError": 0x94185f, b"ContractError": 0x94180d,
                     b"offset (usize)": 0x94181a, b"0123456789abcdef": 0x455d40, b"\x0f"*16: 0x4503b0}[literal]
                if not (read(d, length) == literal):
                    raise AssertionError()
                entry["literal_hex"] = literal.hex()
            fields.append(dict(entry, destination=d))
        if not (len(fields) == {DECODE: 20, DROP: 5, TEXT: 5, A: 2, HEX: 11, SIMD: 4}[a]):
            raise AssertionError()
        if a == A:
            if not ([(r["offset"], r["destination"]) for r in fields] == [(59, HEX), (66, 0x94181a)]):
                raise AssertionError()
        if a == DROP and CONTROL:
            from byte_progress import compare
            metrics = compare(raw, body, fields)
            if not (not metrics["relocation_qualified"] and len(metrics["non_relocation_difference_offsets"]) == 7):
                raise AssertionError()
            for field in fields:
                off = field["offset"]
                if not (a+off+4+struct.unpack_from("<i", body, off)[0] == field["destination"]):
                    raise AssertionError()
            print("unmatched error drop", hex(a), metrics, "LSDA equal", table == native)
            rows.append(dict(start=a, end=end, symbol=sym.name, source_offset=len(blob),
                             source_body_sha256=sha(raw), target_body_sha256=sha(body),
                             lsda=ptr, source_table=table.hex(), target_table=native.hex(),
                             comparison=metrics, relocations=fields))
            blob += raw
            continue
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
    if not (mode in ("--record", "--register", "--check", "--control")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    if CONTROL:
        return
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-revert-decode-{a:x}", component="foundation", target="node115",
                 dependency="vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label="alloy-sol-types GenericRevertReason::decode (0x5bd9010)",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO alloy-sol-types 1.6.1 GenericRevertReason and alloy-primitives 1.6.1",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, RPC caller and two tagged word reads and equal-size compiler symbol",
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
