"""Static #115 rate comparison. Run from the checkout root through replay.sh."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

P = Path(__file__).parent
OLD = P.parent / "RE-004-fees-rate-tuple"
sys.path.insert(0, str(OLD))
import census as prior

assert __debug__
target = prior.target
sha = prior.sha
image = Path(target.BINARY).read_bytes()
digest = target.check_digest(image)
img = target.Image(image)
fs = target.Fdes(img)
assert img.read(0x929be6, 15) == b"FeeRateMapSerde"
error = b"expected i8 and bytes"
assert img.read(0x9205ed, len(error)) == error
baseline = json.loads((OLD / "census.json").read_text(encoding="utf-8"))
assert digest == baseline["target_sha256"]
records, windows, bodies = [], [], b""
log = [f"node #115 {digest}"]
deps = Path("work/m-fees-a/build/out/release/deps")
functions = {}
for obj in deps.glob("*.hl_node115_stake_rmp.*.rcgu.o"):
    elf = ELFFile(obj.open("rb"))
    for sym in elf.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and "serialize_newtype_struct" in sym.name:
            if sym["st_size"]:
                assert sym["st_size"] not in functions
                functions[sym["st_size"]] = elf, sym

for idx, (va, length) in enumerate([(prior.OWN, 772), (prior.REF, 676)]):
    old = baseline["records"][idx]
    frame = fs.range_of(va)
    assert frame["start"] == va and frame["end"] == va + length
    dst = img.read(va, length)
    assert sha(dst) == old["target_body_sha256"]
    xrefs = prior.xrefs(img, fs, va)
    calls = prior.edges(img, fs, va)
    elf, sym = functions[length]
    sec = elf.get_section(sym["st_shndx"])
    raw = sec.data()
    assert sec.name.startswith(".text.") and sym["st_value"] == 0 and len(raw) == length
    unwind = prior.unwind(elf, sym, frame, img, True)
    symbols = elf.get_section_by_name(".symtab")
    fields = []
    placed = bytearray(raw)
    pending = iter(calls)
    for rel in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
        off, kind = rel["r_offset"], rel["r_info_type"]
        symbol = symbols.get_symbol(rel["r_info_sym"])
        assert rel["r_addend"] == -4 and raw[off:off+4] == bytes(4)
        if kind == 4:
            edge = next(pending)
            assert raw[off-1] == 0xe8 and va + off == edge["site"] + 1
            dest, label = edge["destination"], edge["label"]
            assert label in symbol.name
        else:
            assert kind == 2 and raw[off-3:off] == bytes.fromhex("488d05")
            data = elf.get_section(symbol["st_shndx"])
            assert symbol["st_value"] == 0 and data.data() == error
            dest, label = 0x9205ed, "InvalidDataModel"
        struct.pack_into("<i", placed, off, dest - (va + off + 4))
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4,
                           label=label, symbol_va=dest, symbol=symbol.name or data.name))
    assert next(pending, None) is None and len(fields) == 11
    assert placed == dst
    for off in range(length):
        for bit in range(8):
            changed = bytearray(dst)
            changed[off] ^= 1 << bit
            assert placed != changed
    equal = sum(a == b for a, b in zip(raw, dst, strict=True))
    log.extend([f"{va:#x}..{frame['end']:#x} previous {old['compiled']} rebuilt {length} raw {equal}/{length}",
                f"object {sha(raw)} target {sha(dst)}",
                "sites " + " ".join(hex(r["site"]) for r in xrefs),
                "offset:destination " + " ".join(f"{r['offset']}:{r['symbol_va']:#x}" for r in fields),
                f"placed equal, CFI equal, {length*8} single-bit mutations rejected"])
    records.append(dict(start=va, end=frame["end"], frame=frame, symbol=sym.name,
                        target_body_sha256=sha(dst), source_body_sha256=sha(raw),
                        raw_equal_bytes=equal, xrefs=xrefs, unwind=unwind, relocations=fields))
    base = P.relative_to(Path.cwd()).as_posix()
    path = base + "/records.json"
    windows.append(dict(id=prior.WINDOW_PREFIX + format(va, "x"), target="node115",
                        component="fees", dependency="vendored-crates", start=va,
                        end=frame["end"], label="FeeRateMapSerde copied lanes to " +
                        ("owned" if idx == 0 else "borrowed") + " Vec via rmp-serde",
                        target_body_sha256=sha(dst), source_kind="Rust 1.95.0 ThinLTO rmp-serde 1.3.0",
                        boundary_basis="Complete #115 .text FDE and post-LTO serialize_newtype_struct STT_FUNC",
                        source=dict(path=base + "/bodies.bin", encoding="binary", offset=len(bodies),
                                    length=length, body_sha256=sha(raw)), evidence=path,
                        relocations=dict(path=path, pointer=["records", idx, "relocations"])))
    bodies += raw

for record, window in zip(records, windows, strict=True):
    assert record["start"] == window["start"]
    record.update(end=window["end"], source_offset=window["source"]["offset"],
                  source_body_sha256=window["source"]["body_sha256"])

import re


def comparison_key(obj):
    # Metadata salts may differ between two otherwise identical rustc builds.
    if isinstance(obj, list):
        return [comparison_key(v) for v in obj]
    if not isinstance(obj, dict):
        return obj
    result = {k: comparison_key(v) for k, v in obj.items()}
    if "symbol" in obj:
        name = re.sub(r"17h[0-9a-f]{16}E(?=\.llvm\.|$)", "17hE", obj["symbol"])
        name = re.sub(r"\.llvm\.[0-9]+$", ".llvm", name)
        result["symbol"] = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", name)
    if "object_fde" in obj:
        # prior.unwind has already followed the displacement and compared
        # the referenced CIE to the target. Keep the CIE and all other bytes.
        assert "cie" in obj
        value = bytes.fromhex(obj["object_fde"])
        assert len(value) > 8 and int.from_bytes(value[4:8], "little") != 0
        result["object_fde"] = (value[:4] + bytes(4) + value[8:]).hex()
    return result


def encode(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()

print(*log, sep="\n")
for name, content in {
    "records.json": encode(dict(target_sha256=digest, records=records)),
    "candidates.json": encode(dict(windows=windows)),
    "bodies.bin": bodies,
    "offline.log": ("\n".join(log) + "\n").encode(),
}.items():
    if sys.argv[1:] == ["--write"]:
        (P / name).write_bytes(content)
    else:
        if name == "records.json":
            Path("work/m-fees-a-rebuilt.json").write_bytes(content)
            expected = json.loads((P / name).read_bytes())
            assert comparison_key(expected) == comparison_key(json.loads(content)), name
        else:
            assert (P / name).read_bytes() == content, name
