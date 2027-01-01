"""RE-004 #3908. ReserveAccumulator MessagePack writer 0x420ef00 for the rmp-serde FallibleWriter buffer."""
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
A, N = 0x420ef00, 448
CALLERS = [(0x416ec60, 0x416efe2)]
TEXT = {0x45a090: b"spot", 0x7c8ad9: b"order_ntl", 0x7c8ae2: b"max_px", 0x7c8ae8: b"ema"}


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
    defs = {}
    for path in sorted((out / "t/release/deps").glob("reserve_accumulator_fallible-*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] and sym.name:
                defs[sym.name] = (path, obj, sym)
    name, = [k for k in defs if "18ReserveAccumulator" in k and "14FallibleWriter" in k and defs[k][2]["st_size"] == N]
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
        else:
            assert k == 4 and dest in fdes, (hex(off), symbol)
            _, other, callee = defs[symbol.removeprefix(".text.")]
            code = other.get_section(callee["st_shndx"])
            x, y = code.data(), read(dest, fdes[dest]["end"] - dest)
            h = dict(start=dest, symbol=symbol, source_size=len(x), target_size=len(y),
                     source_sha256=sha(x), target_sha256=sha(y))
            if h not in helpers:
                helpers.append(h)
        fields.append(field)
    assert len(set(seen.values())) == len(seen)
    for h in helpers:
        print(hex(h["start"]), h["source_size"], h["target_size"], h["symbol"][:90])
    metrics = check(A, raw, fields, b"", native, b"")
    cfi = dict(frames(prior.NODE, {(A, A+N)}))[A, A+N]
    local_frames = frames(path, {(0, N)})
    assert len(cfi) > 1 and local_frames and all(rows_ == cfi for _, rows_ in local_frames)
    print(hex(A), N, "fallible", metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"],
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
    record = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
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
    w = dict(id=f"node115-re004-rafall-{a:x}", component="exchange", target="node115",
             start=a, end=end, target_body_sha256=row["target_body_sha256"],
             label=f"ReserveAccumulator MessagePack writer, rmp-serde FallibleWriter buffer ({a:#x})",
             evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO ReserveAccumulator serializer probe",
             source=dict(path=str(BIN), encoding="binary", length=end-a, offset=0, body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE, rmp-serde caller edges and decoded CFI, equal-size compiler symbol",
             relocations=dict(path=str(DOC), pointer=["records", 0, "relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
    assert hits == [w] or (mode == "--register" and not hits), hits
    if mode == "--register":
        upsert_windows([w], shard="research/byte-windows/fp-exchange.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
