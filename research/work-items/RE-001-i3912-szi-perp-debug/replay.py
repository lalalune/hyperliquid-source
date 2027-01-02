"""Static node 115 comparison of Debug for a signed perp size, Szi(value, Perp), at 0x42167b0."""
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-genesis-account-cleanup")
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
TARGET, SIZE, SLOT = 0x42167b0, 196, 0x648ce60
KIND, PERP = 0x6483fa0, 0x45a0d0
WRITE, I64 = 0x64df6f0, 0x64e0bc8
BIND = {0x0d: (0x7c8b60, b"Szi"), 0x33: (0x46dd7f0, None), 0x47: (I64, None),
        0x5a: (0x433a2e, b"\xc0\x01(\xc0\x00"), 0x6b: (WRITE, None), 0x79: (KIND, None),
        0x8a: (0x43df9a, b"\x02, \xc0\x00"), 0x9b: (WRITE, None), 0xa6: (0x7c8b5f, b")")}


def compile_probe(out):
    subprocess.run(["rustc", "+1.95.0", "-O", "--edition=2024", "-Coverflow-checks=yes", "-Clto=thin",
                    "-Ccodegen-units=16", "-Csave-temps", "-Clinker=true", "--out-dir", out,
                    HERE / "szi.rs"], check=True)
    hits = []
    for path in sorted(out.glob("szi.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if "PerpSzi" in sym.name and "Debug" in sym.name and sym["st_size"]:
                hits.append((obj, sym))
    (obj, sym), = hits
    return obj, sym


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fde = fdes[TARGET]
    if not (fde["end"] == TARGET+SIZE and fde["section"] == ".text" and not fde["lsda"]):
        raise AssertionError()
    if not (read(SLOT-24, 24) == struct.pack("<QQQ", 0, 8, 8) and links[SLOT] == TARGET):
        raise AssertionError()
    if not (read(KIND+8, 8) == struct.pack("<Q", 4) and links[KIND] == PERP and read(PERP, 4) == b"Perp"):
        raise AssertionError()
    if not (links[WRITE] == 0x1680500):
        raise AssertionError()
    print("vtable slot", hex(SLOT), "KIND record", hex(KIND), "-> Perp", hex(PERP))
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        obj, sym = compile_probe(Path(tmp))
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (len(raw) == sym["st_size"] == SIZE and not obj.get_section_by_name(".gcc_except_table." + sym.name)):
            raise AssertionError()
        rela = obj.get_section_by_name(".rela" + sec.name)
        syms = obj.get_section(rela["sh_link"])
        fields = []
        for r in rela.iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            name = s.name or obj.get_section(s["st_shndx"]).name
            off, kind = r["r_offset"], r["r_info_type"]
            dest, data = BIND[off]
            if not (raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=kind, addend=r["r_addend"], symbol=name, destination=dest)
            if data is not None:
                if not (kind == 2 and read(dest, len(data)) == data):
                    raise AssertionError()
                local = obj.get_section(s["st_shndx"]).data()
                i = s["st_value"] + r["r_addend"] + 4
                if not (local[i:i+len(data)] == data):
                    raise AssertionError(name)
            elif dest in (WRITE, I64):
                if not (kind == 9 and ("fmt5write" in name if dest == WRITE else "impx" in name)):
                    raise AssertionError()
                field["relative_addend"] = links[dest]
            elif dest == KIND:
                if not (kind == 2 and "KIND" in name):
                    raise AssertionError()
                field["relative_addend"] = links[dest]
            else:
                if not (kind == 2 and "Display" in name):
                    raise AssertionError()
            fields.append(field)
        if not (sorted(f["offset"] for f in fields) == sorted(BIND)):
            raise AssertionError()
    native = read(TARGET, SIZE)
    metrics = check(TARGET, raw, fields, b"", native, b"")
    for pos in range(SIZE+1):
        bad = bytearray(native)
        if pos == SIZE:
            bad.pop()
        else:
            bad[pos] ^= 1
        try:
            check(TARGET, raw, fields, b"", bad, b"")
        except AssertionError as e:
            if not (str(e) in ("extent", "instruction", "destination")):
                raise AssertionError()
        else:
            raise AssertionError("accepted mutation")
    print(hex(TARGET), hex(TARGET+SIZE), sha(raw), metrics, "rejected", SIZE+1)
    row = dict(start=TARGET, end=TARGET+SIZE, fde=fde["fde"], source_offset=0, symbol=sym.name,
               target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics, relocations=fields)
    return raw, dict(target_sha256=prior.SHA, records=[row], source_sha256=sha((HERE/"szi.rs").read_bytes()))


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
    row = doc["records"][0]
    a, end = row["start"], row["end"]
    w = dict(id=f"node115-i3912-szi-perp-debug-{a:x}", component="assets", target="node115",
             start=a, end=end, target_body_sha256=row["target_body_sha256"],
             label=f"Debug text of a signed perp size: Szi(value, Perp) ({a:#x})",
             evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO Szi Debug probe",
             source=dict(path=str(BIN), encoding="binary", length=end-a, offset=0,
                         body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete node 115 FDE, (0,8,8) vtable slot, equal-size compiler symbol",
             relocations=dict(path=str(DOC), pointer=["records", 0, "relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
    if not (hits == [w] or (mode == "--register" and not hits)):
        raise AssertionError()
    if mode == "--register":
        upsert_windows([w], shard="research/byte-windows/fp-assets.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
