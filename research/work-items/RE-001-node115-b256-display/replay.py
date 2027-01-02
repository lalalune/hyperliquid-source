"""Rebuild B256 Display and both reachable SSSE3 encoders without linking."""
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-genesis-account-cleanup")
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "display.bin", HERE / "records.json"
REF, VALUE = 0x5bda6f0, 0x5bddcb0
GENERAL, SHORT = 0x5bd9eb0, 0x5bddee0
ENDS = {REF: 0x5bda91f, VALUE: 0x5bdded8, SHORT: 0x5bde00f, GENERAL: 0x5bd9fef}
LABELS = {REF: "core::fmt::Display for &alloy_primitives::B256",
          VALUE: "alloy-primitives 1.5.2 FixedBytes<32> Display",
          SHORT: "const-hex 1.14.0 encode_ssse3 for B256 Display"}


def objects(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j4",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out,
                    "-p", "alloy-primitives", "-p", "const-hex"], check=True)
    deps = out / "release/deps"
    lib, = deps.glob("liballoy_primitives-*.rlib")
    built, shared = {}, {}
    for fmt, helper, n in [(REF, GENERAL, 16), (VALUE, SHORT, 1)]:
        dst = out / str(n)
        dst.mkdir(exist_ok=True)
        cmd = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", f"-Ccodegen-units={n}",
               "--edition=2021", "-Clto=thin", "-Csave-temps", "-Clinker=true",
               "--crate-name", "i5fmt", "--out-dir", dst, "-L", f"dependency={deps}",
               "--extern", f"alloy_primitives={lib}"]
        if fmt == REF:
            cmd += ["--cfg", "by_ref"]
        subprocess.run(cmd + [HERE / "src/main.rs"], check=True)
        for path in dst.glob("i5fmt.i5fmt.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym.name.startswith("anon.") and sym["st_size"] == 16:
                    shared[sym.name] = obj.get_section(sym["st_shndx"]).data()[sym["st_value"]:sym["st_value"]+16]
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "fmt..Display$GT$3fmt" in sym.name:
                    if not (("$RF$T" if fmt == REF else "FixedBytes") in sym.name):
                        raise AssertionError()
                    a = fmt
                elif "const_hex4arch3x8612encode_ssse3" in sym.name:
                    a = helper
                else:
                    continue
                if not (a not in built):
                    raise AssertionError()
                sec = obj.get_section(sym["st_shndx"])
                if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size == ENDS[a]-a):
                    raise AssertionError()
                if not (obj.get_section_by_name(".gcc_except_table." + sym.name) is None):
                    raise AssertionError()
                built[a] = obj, sym, sec
    if not (built.keys() == ENDS.keys()):
        raise AssertionError()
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
    refs = {REF: [0x5bd8238], VALUE: [0x5bdc7b2, 0x5bdc809, 0x5bdc844, 0x5bdc9cf, 0x5bdca02]}
    for a, parent, end in [(REF, 0x5bd7df0, 0x5bd84d3), (VALUE, 0x5bdbf30, 0x5bdcfbf)]:
        if not (fdes[parent]["end"] == end):
            raise AssertionError()
        if not ([i.address for i in prior.insns(read(parent, end-parent), parent)
                if i.mnemonic == "lea" and "rip" in i.op_str and prior.target(i) == a] == refs[a]):
            raise AssertionError()
        print("formatter reference", hex(parent), [hex(ip) for ip in refs[a]])
    built, shared = objects(out)
    blob, rows = bytearray(), []
    for a, end in ENDS.items():
        if not ((fdes[a]["end"], fdes[a]["lsda"], fdes[a]["section"]) == (end, None, ".text")):
            raise AssertionError()
        obj, sym, sec = built[a]
        raw = sec.data()
        body = read(a, end-a)
        rels = obj.get_section_by_name(".rela" + sec.name)
        syms = obj.get_section(rels["sh_link"])
        fields = []
        for r in rels.iter_relocations():
            off, kind = r["r_offset"], r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            target = syms.get_symbol(r["r_info_sym"])
            name = target.name or obj.get_section(target["st_shndx"]).name
            entry = dict(offset=off, width=4, symbol=name, kind=kind, addend=-4)
            if kind == 9:
                if name.endswith("5CACHE"):
                    d, dest = 0x64dfa60, 0x6500098
                else:
                    if not (name.endswith("21detect_and_initialize")):
                        raise AssertionError()
                    d, dest = 0x64dfa68, 0x5cadd50
                if not (links[d] == dest):
                    raise AssertionError()
                entry["referent"] = dest
            elif kind == 4:
                if not (a in refs):
                    raise AssertionError()
                d = GENERAL if a == REF else SHORT
                if not (name.removeprefix(".text.") == built[d][1].name):
                    raise AssertionError()
            else:
                if not (kind == 2):
                    raise AssertionError()
                pos = target["st_value"]
                literal = (shared[name] if target["st_shndx"] == "SHN_UNDEF" else
                           obj.get_section(target["st_shndx"]).data()[pos:pos+16])
                d = {b"0123456789abcdef": 0x455d40, b"\x0f"*16: 0x4503b0}[literal]
                if not (read(d, 16) == literal):
                    raise AssertionError()
                entry["literal_hex"] = literal.hex()
            fields.append(dict(entry, destination=d))
        if not (len(fields) == (11 if a in refs else 4)):
            raise AssertionError()
        metrics = check(a, raw, fields, None, body, None)
        if a in refs:
            ins = list(prior.insns(body, a))
            if not ([i.address for i in ins if i.mnemonic == "call" and "rax + 0x18" in i.op_str] == [
                0x5bda912 if a == REF else 0x5bddecb]):
                raise AssertionError()
            calls = [j for j, i in enumerate(ins) if i.mnemonic == "call" and i.op_str.startswith("0x")]
            for j, length in zip(calls, [32, 2, 2], strict=True):
                if not (int(ins[j].op_str, 16) == (GENERAL if a == REF else SHORT)):
                    raise AssertionError()
                moves = [i for i in ins[j-2:j] if i.mnemonic == "mov" and i.op_str.startswith("esi, ")]
                if not (len(moves) == 1 and int(moves[0].op_str[5:], 0) == length):
                    raise AssertionError()
        print(hex(a), hex(end), sym.name, sha(raw))
        print(metrics)
        for off, reason in [(0, "instruction"), (None, "extent")] + [
                (field["offset"], "destination") for field in fields]:
            bad = bytearray(body)
            if off is None:
                bad.pop()
            else:
                bad[off] ^= 1
            try:
                check(a, raw, fields, None, bad, None)
            except AssertionError as e:
                if not (str(e) == reason):
                    raise AssertionError()
            else:
                raise AssertionError(("mutation accepted", off))
        print("rejected opcode, short extent and", len(fields), "displacements")
        rows.append(dict(start=a, end=end, source_offset=len(blob), symbol=sym.name,
                         target_body_sha256=sha(body), source_body_sha256=sha(raw),
                         comparison=metrics, relocations=fields))
        blob += raw
    support = rows.pop()
    if not (support["start"] == GENERAL):
        raise AssertionError()
    return blob, dict(target_sha256=prior.SHA, records=rows, existing_helper=support)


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
        w = dict(id=f"node115-b256-display-{a:x}", component="foundation", target="node115",
                 dependency="rust-core" if a == REF else "vendored-crates", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO alloy-primitives 1.5.2 and const-hex 1.14.0",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, formatter or call xrefs, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows[:1], shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
        upsert_windows(windows[1:], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
