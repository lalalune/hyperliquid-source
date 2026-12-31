"""Static #115 Debug comparisons for value and reference forms of Px and Sz."""
import csv
import io
import json
import struct
import subprocess
import tempfile
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-genesis-account-cleanup")
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
# (quantity, market, by reference) -> (function, one vtable method slot)
CASES = {
    (b"Px", b"Perp", False): (0x269bda0, 0x64300c8),
    (b"Px", b"Spot", False): (0x269be70, 0x6430088),
    (b"Sz", b"Spot", False): (0x269bf40, 0x6430108),
    (b"Sz", b"Perp", False): (0x269c010, 0x64300e8),
    (b"Sz", b"Spot", True): (0x26a0c10, None),
    (b"Sz", b"Perp", True): (0x26a0ce0, None),
    (b"Px", b"Perp", True): (0x26a0db0, 0x6430068),
    (b"Px", b"Spot", True): (0x26a1110, 0x6430028),
}
LABELS = {a: market.decode() + (" &" if ref else " ") + qty.decode() + " Debug"
          for (qty, market, ref), (a, _) in CASES.items()}
MARKETS = {b"Spot": (0x64374e8, 0x45a114), b"Perp": (0x64374d8, 0x45a0d0)}
LITERALS = {0x5f4208: b"Px", 0x5f420b: b"Sz", 0x5f420a: b")",
            0x433a2e: b"\xc0\x01(\xc0\x00", 0x43df9a: b"\x02, \xc0\x00"}
BOOK = {0x26a0db0: (0x241e4b0, 0x241e5f1), 0x26a0ce0: (0x241e4b0, 0x241e60d),
        0x26a1110: (0x241f050, 0x241f191), 0x26a0c10: (0x241f050, 0x241f1ad)}


def frames(obj, sec, fde, image):
    syms = obj.get_section_by_name(".symtab")
    off, = [r["r_offset"] - 8 for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if r["r_info_type"] == 2 and r["r_addend"] == 0
            and obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == sec.name]

    def record(data, at):
        return data[at:at+4+struct.unpack_from("<I", data, at)[0]]

    src = record(obj.get_section_by_name(".eh_frame").data(), off)
    dst = record(image, fde["fde"])
    assert src[12:17] == dst[12:17] == struct.pack("<IB", len(sec.data()), 0)
    assert src[17:].rstrip(b"\0") == dst[17:].rstrip(b"\0")
    return [src.hex(), dst.hex()]


def compile_probe(out):
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-O", "--edition=2024", "-Coverflow-checks=yes", "-Clto=thin",
                    "-Ccodegen-units=16", "-Csave-temps", "-Clinker=true", "--out-dir", out,
                    HERE / "qty.rs"], check=True)
    defs = {}
    for path in out.glob("qty.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] == "SHN_UNDEF" or not sym["st_size"]:
                continue
            if sym.name.startswith("anon.") or "$GT$3fmt" in sym.name:
                defs[sym.name] = obj, obj.get_section(sym["st_shndx"]), sym["st_size"]
    return defs


def refs(obj, sec):
    rs = obj.get_section_by_name(".rela" + sec.name)
    syms = obj.get_section(rs["sh_link"])
    for r in rs.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield r, sym.name or obj.get_section(sym["st_shndx"]).name


def run(out):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("Linux AMD64 node #115", prior.SHA, flush=True)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    with Path("research/work-items/RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        defs = compile_probe(Path(tmp))
    selected, bindings = {}, {}

    def local(obj, symbol):
        sec = obj.get_section_by_name(symbol)
        if sec:
            return sec.data()
        if symbol.startswith(".Lanon."):
            sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(symbol)
            start = sym["st_value"]
            return obj.get_section(sym["st_shndx"]).data()[start:start+sym["st_size"]]
        return defs[symbol][1].data()

    def market_name(obj, record):
        sec = obj.get_section_by_name(record)
        assert sec.data() == struct.pack("<QQ", 0, 4)
        (r, sym), = refs(obj, sec)
        assert r["r_offset"] == 0 and r["r_info_type"] == 1
        i = r["r_addend"]
        return local(obj, sym)[i:i+4]

    witnesses = {}
    for name, (obj, sec, n) in defs.items():
        if n not in (196, 199) or "Debug$GT$3fmt" not in name:
            continue
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
        assert sym["st_info"]["type"] == "STT_FUNC" and not sym["st_value"]
        by_ref = n == 199
        fields = list(refs(obj, sec))
        qty = local(obj, fields[0][1])
        market = market_name(obj, fields[5][1])
        a, slot = CASES[qty, market, by_ref]
        assert a not in selected
        fat, chars = MARKETS[market]
        assert links[fat] == chars and read(chars, 4) == market
        assert read(fat, 16) == local(obj, fields[5][1])
        if slot:
            assert read(slot-24, 24) == struct.pack("<QQQ", 0, 8, 8) and links[slot] == a
        if by_ref:
            parent, site = BOOK[a]
            assert fdes[parent]["end"] == parent+448
            op, = [i for i in prior.insns(read(parent, 448), parent) if i.address == site]
            assert op.mnemonic == "lea" and prior.target(op) == a
        selected[a] = name
        witnesses[a] = dict(method_slot=slot, book=BOOK.get(a), market=market.decode(),
                            market_address=chars, quantity=qty.decode(), reference=by_ref)
        is_px = qty == b"Px"
        bindings[a] = [0x5f4208 if is_px else 0x5f420b, 0x24a7c50, 0x26e3130 if is_px else 0x64e0a98,
                       0x433a2e, 0x64df6f0, fat, 0x43df9a, 0x64df6f0, 0x5f420a]
    assert set(selected) == set(LABELS)
    helpers = {}
    support = {}
    pads = {0x64dfa00: (0x167e9d0, "12pad_integral"), 0x64df720: (0x167fa70, "3pad")}
    for addr, size in [(0x24a7c50, 19), (0x26e3130, 254)]:
        (child, (co, cs, n)), = [(k, v) for k, v in defs.items() if v[2] == size and "Display$GT$3fmt" in k]
        assert fdes[addr]["end"] == addr+size and len(cs.data()) == size
        dests = [0x64df720] if size == 19 else [0x46ea12, 0x64dfa00]
        ops = []
        for (r, target), dest in zip(refs(co, cs), dests, strict=True):
            off, kind = r["r_offset"], r["r_info_type"]
            assert r["r_addend"] == -4 and cs.data()[off:off+4] == bytes(4)
            op = dict(offset=off, width=4, kind=kind, addend=-4, symbol=target, destination=dest)
            if dest in pads:
                va, suffix = pads[dest]
                assert kind == 9 and target.endswith(suffix) and links[dest] == va and va in fdes
                op["relative_addend"] = va
            else:
                pairs = "".join(f"{i:02d}" for i in range(100)).encode()
                assert kind == 2 and read(dest, 200) == pairs == local(co, target)
                op["digits_sha256"] = sha(pairs)
            ops.append(op)
        result = check(addr, cs.data(), ops, b"", read(addr, size), b"")
        support[hex(addr)] = dict(symbol=child, comparison=result, relocations=ops,
                                  source_hex=cs.data().hex(), target_sha256=sha(read(addr, size)))
        helpers[addr] = child
        print("helper", hex(addr), size, "checked", len(ops), "operands", flush=True)
    rows, blob = [], b""
    for a in sorted(selected):
        name = selected[a]
        obj, sec, n = defs[name]
        raw = sec.data()
        fde = fdes[a]
        assert fde["section"] == ".text" and not fde["lsda"] and fde["end"] == ledger[a] == a+n
        assert not obj.get_section_by_name(".gcc_except_table." + name)
        assert len(raw) == n
        dests = bindings[a]
        fields = []
        for (r, sym), dest in zip(refs(obj, sec), dests, strict=True):
            kind = r["r_info_type"]
            assert r["r_addend"] == -4 and raw[r["r_offset"]:r["r_offset"]+4] == bytes(4)
            field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=sym, destination=dest)
            if dest in LITERALS:
                data = local(obj, sym)
                assert kind == 2 and data == LITERALS[dest] == read(dest, len(data))
            elif dest == 0x64e0a98:
                assert kind == 9 and "impy" in sym and "Display" in sym and links[dest] == 0x1689420
                field["relative_addend"] = links[dest]
            elif dest == 0x64df6f0:
                assert kind == 9 and "core3fmt5write" in sym and links[dest] == 0x1680500
                field["relative_addend"] = links[dest]
            elif dest in (0x64374d8, 0x64374e8):
                assert kind == 2 and market_name(obj, sym) == read(links[dest], 4)
                field["relative_addend"] = links[dest]
            else:
                assert kind == 2 and sym.removeprefix(".text.") == helpers[dest]
            fields.append(field)
        native = read(a, n)
        metrics = check(a, raw, fields, b"", native, b"")
        for pos in range(n+1):
            bad = bytearray(native)
            if pos == n:
                bad.pop()
            else:
                bad[pos] ^= 1
            try:
                check(a, raw, fields, b"", bad, b"")
            except AssertionError as e:
                assert str(e) in ("extent", "instruction", "destination")
            else:
                raise AssertionError("accepted mutation")
        print(hex(a), hex(a+n), sha(raw), metrics, "rejected", n+1, flush=True)
        rows.append(dict(start=a, end=a+n, fde=fde["fde"], source_offset=len(blob), symbol=name,
                         target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                         relocations=fields, frames=frames(obj, sec, fde, image), witness=witnesses[a]))
        blob += raw
    for i in [0, 2, 4, 6]:
        left, right = rows[i:i+2]
        assert left["symbol"] != right["symbol"] and left["source_body_sha256"] == right["source_body_sha256"]
        for row, other in [(left, right), (right, left)]:
            a, off = row["start"], row["source_offset"]
            n = row["end"]-a
            try:
                check(a, blob[off:off+n], other["relocations"], b"", read(a, n), b"")
            except AssertionError as e:
                assert str(e) == "destination"
            else:
                raise AssertionError("accepted swapped market")
    print("eight exchanged market assignments rejected", flush=True)
    return blob, dict(target_sha256=prior.SHA, records=rows, helpers=support, source_sha256=sha((HERE/"qty.rs").read_bytes()))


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
        w = dict(id=f"node115-market-quantity-debug-{a:x}", component="assets", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO market quantity Debug probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, formatter xrefs, child and vtable edges, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        assert hits == [w] or (mode == "--register" and not hits)
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-assets.json", evidence=pins)
    else:
        assert pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
