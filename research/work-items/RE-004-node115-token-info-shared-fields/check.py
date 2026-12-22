"""RE-004 #3908. Spot TokenInfo FallibleWriter serializer 0x3c44290 whose field writers take the key."""
import io
import json
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
sys.path.insert(0, "research/work-items/RE-001-node115-runtime-config-rmp")
from replay import frames, stable_names, check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
A, N = 0x3c44290, 1076
CALLERS = [(0x41a4ea0, 0x41a4f8b), (0x41a4ea0, 0x41a4fc9), (0x41a4ea0, 0x41a50cd)]
HEX, HEX_BODY = 0x64e4d08, 0x2eabb50
TEXT = {0x4592b8: b"deployer", 0x45a1e4: b"spec", 0x7b999d: b"spots", 0x7b99a2: b"deploy_time",
        0x459f78: b"Time", 0x7b99ad: b"deploy_gas_wei", 0x7b99d0: b"seeded_usdc",
        0x7b99db: b"non_circulating_users"}
KEYED = {0x3d30690: b"seeded_usdc", 0x3d35e90: b"non_circulating_users"}


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    fde = fdes[A]
    assert fde["end"] - A == N and fde["section"] == ".text" and not fde["lsda"]
    native = read(A, N)
    for parent, site in CALLERS:
        ins, = [i for i in prior.insns(read(parent, fdes[parent]["end"]-parent), parent) if i.address == site]
        assert ins.mnemonic == "call" and prior.target(ins) == A, hex(site)
    for location, literal in TEXT.items():
        assert read(location, len(literal)) == literal
    got = elf.get_section_by_name(".got")
    assert got["sh_addr"] <= HEX <= got["sh_addr"] + got["sh_size"] - 8
    slot, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == HEX]
    assert slot["r_info_type"] == 8 and slot["r_addend"] == HEX_BODY and HEX_BODY in fdes
    defs = {}
    for path in sorted((out / "tokens").glob("replies.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and sym.name:
                defs[sym.name] = (path, obj, sym)
    name, = [k for k in defs if "replies..TokenInfo$u20" in k and defs[k][2]["st_size"] == N]
    path, obj, sym = defs[name]
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    assert len(raw) == N and sym["st_value"] == 0
    assert obj.get_section_by_name(".gcc_except_table."+name) is None
    rel = obj.get_section_by_name(".rela"+sec.name)
    fields, seen, helpers = [], {}, []
    for r in rel.iter_relocations():
        ref = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        k, off = r["r_info_type"], r["r_offset"]
        assert r["r_addend"] == -4 and raw[off:off+4] == bytes(4)
        dest = A + off + 4 + int.from_bytes(native[off:off+4], "little", signed=True)
        symbol = ref.name or obj.get_section(ref["st_shndx"]).name
        assert seen.setdefault(symbol, dest) == dest
        field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=symbol)
        if dest in TEXT:
            owner = obj
            if ref["st_shndx"] == "SHN_UNDEF":
                _, owner, ref = defs[ref.name]
            data = owner.get_section(ref["st_shndx"])
            pos = ref["st_value"]
            assert k == 2 and data.data()[pos:pos+len(TEXT[dest])] == TEXT[dest]
            field.update(section=data.name, literal=TEXT[dest].decode())
        elif dest == HEX:
            assert k == 9 and "to_hex_raw" in symbol
            field.update(pointee=HEX_BODY)
        else:
            assert k == 4 and dest in fdes, (hex(off), symbol)
            _, other, callee = defs[symbol.removeprefix(".text.")]
            code = other.get_section(callee["st_shndx"])
            x, y = code.data(), read(dest, fdes[dest]["end"] - dest)
            h = dict(start=dest, symbol=symbol, source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if dest in KEYED:
                assert len(x) == len(y)
                assert all(lit not in x for lit in KEYED.values())
                h["keyed"] = True
            if h not in helpers:
                helpers.append(h)
        fields.append(field)
    assert len(set(seen.values())) == len(seen)
    for h in helpers:
        print(hex(h["start"]), h["source_size"], h["target_size"], "key argument" if h.get("keyed") else "", h["symbol"][:90])
    metrics = check(A, raw, fields, b"", native, b"")
    cfi = dict(frames(prior.NODE, {(A, A+N)}))[A, A+N]
    local_frames = frames(path, {(0, N)})
    assert len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)
    print(hex(A), N, "fallible shared-field", metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
          "fixed", len(cfi)-1, "CFI rows", len(fields), "relocations")
    for i in range(N+1):
        bad = bytearray(native)
        if i == N:
            bad.pop()
        else:
            bad[i] ^= 1
        try:
            check(A, raw, fields, b"", bad, b"")
        except AssertionError as e:
            assert str(e) in ("instruction", "destination", "extent")
        else:
            raise AssertionError("accepted negative")
    print(N+1, "negatives rejected")
    row = dict(start=A, end=A+N, fde=fde["fde"], symbol=name, relocations=fields, source_body_sha256=sha(raw),
               target_body_sha256=sha(native), comparison=metrics, source_offset=0, callers=CALLERS, cfi=cfi)
    return raw, dict(target_sha256=prior.SHA, records=[row], helpers=helpers)


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and stable_names(DOC.read_bytes()) == stable_names(record)
    record = DOC.read_bytes()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    row = doc["records"][0]
    a, end = row["start"], row["end"]
    w = dict(id=f"node115-re004-tokinfo-shared-{a:x}", component="assets", target="node115",
             start=a, end=end, target_body_sha256=row["target_body_sha256"],
             label=f"Spot TokenInfo, fallible MessagePack Serialize with keyed field writers ({a:#x})",
             evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO TokenInfo serializer probe",
             source=dict(path=str(BIN), encoding="binary", length=end-a, offset=0, body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE, rmp-serde caller edges and decoded CFI, equal-size compiler symbol",
             relocations=dict(path=str(DOC), pointer=["records", 0, "relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
    assert hits == [w] or (mode == "--register" and not hits), hits
    if mode == "--register":
        upsert_windows([w], shard="research/byte-windows/fp-assets.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
