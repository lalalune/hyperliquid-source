"""RE-001: compare core Debug on two reference depths with #115."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import compare
from fde_extents import fde_extents
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = [(0x5bd6b90, 0x5bd6ccf, 0x64be750), (0x5bd6cd0, 0x5bd6e12, 0x64be7f0)]
BIN, DOC = HERE / "refs.bin", HERE / "records.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_refs(out):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "-j3",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out, "--", "-Csave-temps"],
                   check=True)
    objects = [ELFFile(io.BytesIO(path.read_bytes())) for path in
               (Path(out) / "release/deps").glob("nybbles_refs-*.nybbles_refs.*.rcgu.o")]
    return [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]


def extract(obj, sym):
    text = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == text.data_size
    rels = obj.get_section_by_name(".rela"+text.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    for r in rels.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        assert r["r_addend"] == -4 and r["r_info_type"] in (2, 9)
        f = dict(offset=r["r_offset"], width=4, addend=-4, symbol=name, kind=r["r_info_type"])
        if name.startswith(".rodata"):
            assert s["st_value"] == 0
            f["literal"] = obj.get_section(s["st_shndx"]).data().hex()
        fields.append(f)
    return text.data(), fields


def qualify(start, raw, native, fields):
    assert len(raw) == len(native), "length"
    metrics = compare(raw, native, fields)
    assert metrics["relocation_qualified"], "opcode"
    for r in fields:
        assert r.get("width", 4) == 4, "relocation field width"
        off = r["offset"]
        assert start+off+4+struct.unpack_from("<i", native, off)[0] == r["destination"], "destination"
    return metrics


def run(out):
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {r["start"]: r["end"] for r in fde_extents(image)[1]}
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        empty = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                 if not r["same_neighbour_attribution_inference"]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    assert links[0x64df6f0] == 0x1680500
    funcs = compile_refs(out)
    (unit, helper), = [(o, s) for o, s in funcs if "LowerHex" in s.name and "ruint" in s.name]
    h, hfields = extract(unit, helper)
    assert len(h) == fdes[0x5bd39f0]-0x5bd39f0
    hcheck = compare(h, read(0x5bd39f0, len(h)), hfields)
    assert hcheck["relocation_qualified"]
    print(SHA, "uncredited LowerHex", sha(h), hcheck)
    blob, rows = b"", []
    for depth, (a, end, table) in enumerate(CASES, 1):
        assert empty[a] == fdes[a] == end
        assert struct.unpack("<4Q", read(table, 32)) == (0, 8, 8, 0) and links[table+24] == a
        (obj, sym), = [(o, s) for o, s in funcs if "RF$T$u20$as$u20$core..fmt..Debug" in s.name
                       and s["st_size"] == end-a]
        raw, fields = extract(obj, sym)
        assert raw.startswith(bytes.fromhex("4c8b1f" if depth == 1 else "488b074c8b18"))
        assert [r["kind"] for r in fields] == [2, 2, 9, 2]
        assert fields[0]["symbol"].removeprefix(".text.") == helper.name
        assert fields[2]["symbol"].endswith("4core3fmt5write")
        for r, dest in zip(fields, [0x5bd39f0, 0x940dab, 0x64df6f0, 0x940da0]):
            r["destination"] = dest
        for idx in (1, 3):
            r = fields[idx]
            literal = bytes.fromhex(r["literal"])
            assert b"Nibbles(0x" in literal and read(r["destination"], len(literal)) == literal
        native = read(a, end-a)
        metrics = qualify(a, raw, native, fields)
        print(hex(a), hex(end), hex(table+24), sha(raw), sym.name)
        print(metrics)
        for off, why in [(0, "opcode"), (None, "length")]+[(r["offset"], "destination") for r in fields]:
            bad = bytearray(native)
            if off is None:
                bad.pop()
            else:
                bad[off] ^= 1
            try:
                qualify(a, raw, bad, fields)
            except AssertionError as e:
                assert str(e) == why
                print("rejected", off, why)
            else:
                raise AssertionError("corruption accepted")
        rows.append(dict(start=a, end=end, table=table, depth=depth, target_body_sha256=sha(native),
                         source_offset=len(blob), source_body_sha256=sha(raw), symbol=sym.name,
                         comparison=metrics, relocations=fields))
        blob += raw
    return blob, dict(target_sha256=SHA, records=rows, lower_hex_sha256=sha(h),
                      lower_hex_check=hcheck, lower_hex_fields=hfields)


def main():
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(out)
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
        w = dict(id=f"node115-nybbles-ref-debug-{a:x}", component="foundation", target="node115",
                 dependency="rust-core", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"core::fmt::Debug for {'&'*(i+1)}nybbles::Nibbles ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 core Debug monomorphization",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, Debug table entry and equal-size fmt symbol",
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
