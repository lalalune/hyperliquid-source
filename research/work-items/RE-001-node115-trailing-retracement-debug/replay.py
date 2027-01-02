"""Bind the two TrailingStopOrder retracement edges using the Spot and Perp string records."""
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
PAD = 0x64078f8
CASES = {
    b"Spot": (0x5a2c0b0, 0x64bac30, 0x5a2d860, 0x57d13a0, 0x64b0ad0, 0x45a114),
    b"Perp": (0x5a2ea20, 0x64babf0, 0x5a2d330, 0x57d1470, 0x64b0ac0, 0x45a0d0),
}
LABELS = {a: (component, market.decode()+" "+label) for market, (_, _, retr, px, _, _) in CASES.items()
          for a, component, label in [(retr, "action-wire", "trailing stop retracement Debug"),
                                      (px, "assets", "Px Debug")]}
EXTRA = {
    b"Spot": (0x57d0db0, 0x594063d, 0x5940e10, 0x64a1830, 0x5a2ece0),
    b"Perp": (0x57d0ce0, 0x59413ad, 0x59409d0, 0x64a17d0, 0x5a2c190),
}
for market, (sz, _, order, _, _) in EXTRA.items():
    LABELS[sz] = ("assets", market.decode()+" Sz Debug")
    LABELS[order] = ("action-wire", market.decode()+" static or trailing order Debug")
LITERALS = {0x9361a2: b"Sz", 0x938561: b"Static", 0x458ce0: b"Trailing",0x93a46f: b"Px", 0x93a46c: b"Pct", 0x46e7c4: b"(", 0x46e7c5: b"(\n",
            0x46e7c2: b",\n", 0x46e84d: b")", 0x93619f: b"Px", 0x9361a1: b")",
            0x433a2e: b"\xc0\x01(\xc0\x00", 0x43df9a: b"\x02, \xc0\x00"}
TABLES = {PAD: [("write_str", 0x1686bd0), ("write_char", 0x1686b70), ("write_fmt", 0x168aa10)]}


def compile_probe(out):
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-O", "--edition=2024", "-Coverflow-checks=yes", "-Clto=thin",
                    "-Ccodegen-units=16", "-Csave-temps", "-Clinker=true", "--out-dir", out,
                    HERE / "i17price.rs"], check=True)
    defs = {}
    for path in out.glob("i17price.*.rcgu.o"):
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
        if not (sec.data() == struct.pack("<QQ", 0, 4)):
            raise AssertionError()
        (r, sym), = refs(obj, sec)
        if not (r["r_offset"] == 0 and r["r_info_type"] == 1):
            raise AssertionError()
        i = r["r_addend"]
        return local(obj, sym)[i:i+4]

    for name, (obj, sec, n) in defs.items():
        if n != 516 or "Debug$GT$3fmt" not in name:
            continue
        price, pct, price2, pct2 = [child for r, child in refs(obj, sec) if r["r_info_type"] == 4]
        if defs[pct][2] == 165:
            continue
        if not (price == price2 and pct == pct2 and defs[pct][2] == 296):
            raise AssertionError()
        co, cs, size = defs[price]
        if not (size == 199):
            raise AssertionError()
        record, = [sym for r, sym in refs(co, cs) if r["r_offset"] == 124]
        market = market_name(co, record)
        parent, vt, retr, px, fat, data = CASES[market]
        if not (retr not in selected and px not in selected):
            raise AssertionError()
        selected.update({retr: name, px: price})
        ops = prior.insns(read(parent, fdes[parent]["end"]-parent), parent)
        targets = [prior.target(i) for i in ops if i.mnemonic == "lea" and "rip" in i.op_str]
        if not ({vt, 0x93c555, 0x93a78b} <= set(targets)):
            raise AssertionError()
        if not (any(i.op_str == "rcx, [rbx + 0xb8]" for i in ops)):
            raise AssertionError()
        if not (read(0x93c555, 11) == b"retracement" and read(0x93a78b, 17) == b"TrailingStopOrder"):
            raise AssertionError()
        if not (read(vt, 24) == struct.pack("<QQQ", 0, 8, 8) and links[vt+24] == retr):
            raise AssertionError()
        if not (links[fat] == data and read(data, 4) == market):
            raise AssertionError()
        if not (read(fat, 16) == local(co, record)):
            raise AssertionError()
        print(market.decode(), "parent", hex(parent), "vtable", hex(vt), "string", hex(data))
        bindings[retr] = [0x93a46f, 0x46e7c4, px, 0x93a46c, 0x46e7c4, 0x53d4ce0, 0x46e7c5, PAD, px,
                          0x46e7c5, PAD, 0x53d4ce0, 0x46e7c2, 0x46e84d]
        bindings[px] = [0x93619f, 0x5616320, 0x581f830, 0x433a2e, 0x64df6f0, fat, 0x43df9a, 0x64df6f0, 0x9361a1]
    helper_targets = {}
    for name, (obj, sec, n) in defs.items():
        if n == 199 and name not in selected.values():
            record, = [sym for r, sym in refs(obj, sec) if r["r_offset"] == 124]
            market = market_name(obj, record)
            sz, site, _, _, _ = EXTRA[market]
            ins, = prior.insns(read(site, 7), site)
            if not (ins.mnemonic == "lea" and prior.target(ins) == sz):
                raise AssertionError()
            if not (sz not in selected):
                raise AssertionError()
            selected[sz] = name
            bindings[sz] = [0x9361a2, 0x5616320, 0x64e0a98, 0x433a2e, 0x64df6f0,
                            CASES[market][4], 0x43df9a, 0x64df6f0, 0x9361a1]
            print(market.decode(), "size reference", hex(site), hex(sz))
        if n != 516 or name in selected.values():
            continue
        static, trail, static2, trail2 = [sym for r, sym in refs(obj, sec) if r["r_info_type"] == 4]
        if not (static == static2 and trail == trail2):
            raise AssertionError()
        co, cs, size = defs[trail]
        if not (size == 165):
            raise AssertionError()
        vt, = [sym for r, sym in refs(co, cs) if r["r_offset"] == 49]
        (method, child), = refs(co, co.get_section_by_name(vt))
        if not (method["r_offset"] == 24 and method["r_info_type"] == 1 and method["r_addend"] == 0):
            raise AssertionError()
        market, = [m for m, case in CASES.items() if selected[case[2]] == child]
        parent = CASES[market][0]
        _, _, order, table, trigger = EXTRA[market]
        if not (links[table+24] == order and order not in selected):
            raise AssertionError()
        for symbol, addr, length in [(static, trigger, 224), (trail, parent, 165)]:
            co, cs, size = defs[symbol]
            if not (size == length == len(cs.data()) == fdes[addr]["end"]-addr):
                raise AssertionError()
            mask = {i for r, _ in refs(co, cs) for i in range(r["r_offset"], r["r_offset"]+4)}
            if not (all(i in mask or x == y for i, (x,y) in enumerate(zip(read(addr, size), cs.data(), strict=True)))):
                raise AssertionError()
            helper_targets[addr] = symbol
        selected[order] = name
        bindings[order] = [0x938561, 0x46e7c4, trigger, 0x458ce0, 0x46e7c4, parent,
                           0x46e7c5, PAD, trigger, 0x46e7c5, PAD, parent, 0x46e7c2, 0x46e84d]
        print(market.decode(), "outer", hex(order), "static", hex(trigger), "trailing", hex(parent))
    if not (set(selected) == set(LABELS)):
        raise AssertionError()
    for addr, size in [(0x5616320, 19), (0x581f830, 254), (0x53d4ce0, 296)]:
        (child, (co, cs, n)), = [(k, v) for k, v in defs.items() if v[2] == size and "$GT$3fmt" in k]
        if not (fdes[addr]["end"] == addr+size and len(cs.data()) == size):
            raise AssertionError()
        mask = {i for r, _ in refs(co, cs) for i in range(r["r_offset"], r["r_offset"]+4)}
        if not (all(i in mask or x == y for i, (x,y) in enumerate(zip(read(addr, size), cs.data(), strict=True)))):
            raise AssertionError()
        print("helper", hex(addr), size, "equal outside", len(mask), "operand bytes")
    rows, blob = [], b""
    for a in sorted(selected):
        name = selected[a]
        obj, sec, n = defs[name]
        raw = sec.data()
        fde = fdes[a]
        if not (fde["section"] == ".text" and not fde["lsda"] and fde["end"] == ledger[a] == a+n):
            raise AssertionError()
        if not (not obj.get_section_by_name(".gcc_except_table." + name)):
            raise AssertionError()
        if not (len(raw) == n):
            raise AssertionError()
        dests = bindings[a]
        fields = []
        for (r, sym), dest in zip(refs(obj, sec), dests, strict=True):
            kind = r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=sym, destination=dest)
            if dest in LITERALS:
                data = local(obj, sym)
                if not (kind == 2 and data == LITERALS[dest] == read(dest, len(data))):
                    raise AssertionError()
            elif dest in TABLES:
                co, cs, size = defs[sym]
                if not (kind == 2 and cs.data() == read(dest, size)):
                    raise AssertionError()
                if not (size == 24 + len(TABLES[dest])*8):
                    raise AssertionError()
                field["methods"] = []
                for i, ((m, method), (token, va)) in enumerate(zip(refs(co, cs), TABLES[dest], strict=True)):
                    off = 24+8*i
                    if not (m["r_offset"] == off and m["r_info_type"] == 1 and not m["r_addend"]):
                        raise AssertionError()
                    if not (token in method and links[dest+off] == va and va in fdes):
                        raise AssertionError()
                    field["methods"].append([off, method, va])
            elif dest == 0x64e0a98:
                if not (kind == 9 and "impy" in sym and "Display" in sym and links[dest] == 0x1689420):
                    raise AssertionError()
                field["relative_addend"] = links[dest]
            elif dest in helper_targets:
                if not (kind == 4 and sym == helper_targets[dest]):
                    raise AssertionError()
            elif dest == 0x64df6f0:
                if not (kind == 9 and "core3fmt5write" in sym and links[dest] == 0x1680500):
                    raise AssertionError()
                field["relative_addend"] = links[dest]
            elif dest in (0x64b0ac0, 0x64b0ad0):
                if not (kind == 2 and market_name(obj, sym) == read(links[dest], 4)):
                    raise AssertionError()
                field["relative_addend"] = links[dest]
            elif dest in (0x5616320, 0x581f830):
                if not (kind == 2 and "Display$GT$3fmt" in sym):
                    raise AssertionError()
                if not (len(local(obj, sym)) == (19 if dest == 0x5616320 else 254)):
                    raise AssertionError()
            else:
                if not (kind == 4 and "Debug$GT$3fmt" in sym):
                    raise AssertionError()
                if dest == 0x53d4ce0:
                    if not (defs[sym][2] == 296):
                        raise AssertionError()
                else:
                    if not (sym == selected[dest]):
                        raise AssertionError()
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
                if not (str(e) in ("extent", "instruction", "destination")):
                    raise AssertionError()
            else:
                raise AssertionError("accepted mutation")
        print(hex(a), hex(a+n), sha(raw), metrics, "rejected", n+1)
        rows.append(dict(start=a, end=a+n, fde=fde["fde"], source_offset=len(blob), symbol=name,
                         target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                         relocations=fields))
        blob += raw
    for i in [0, 2, 4, 6]:
        left, right = rows[i:i+2]
        if not (left["symbol"] != right["symbol"] and left["source_body_sha256"] == right["source_body_sha256"]):
            raise AssertionError()
        for row, other in [(left, right), (right, left)]:
            a, off = row["start"], row["source_offset"]
            n = row["end"]-a
            try:
                check(a, blob[off:off+n], other["relocations"], b"", read(a, n), b"")
            except AssertionError as e:
                if not (str(e) == "destination"):
                    raise AssertionError()
            else:
                raise AssertionError("accepted swapped market")
    print("eight exchanged market assignments rejected")
    return blob, dict(target_sha256=prior.SHA, records=rows)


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
        w = dict(id=f"node115-trailing-retracement-debug-{a:x}", component=LABELS[a][0], target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{LABELS[a][1]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO market retracement Debug probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, formatter xrefs, child and vtable edges, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        for owner in ("assets", "action-wire"):
            group = [w for w in windows if w["component"] == owner]
            upsert_windows(group, shard=f"research/byte-windows/fp-{owner}.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
