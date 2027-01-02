"""Rebuild four #115 reference formatters, resolving the two Result instantiations by child."""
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
BLOCK, NUM, LIST = 0x5a2dea0, 0x5a2e420, 0x5b08a40
TXS, TX_ITEM = 0x5a2d790, 0x64a1910
PAD, ITEM = 0x64078f8, 0x64a1990
LABELS = {BLOCK: "Result with block response vector", NUM: "Result with unsigned word and boxed error",
          TXS: "shared vector of 40-byte client block transactions",
          LIST: "Vec of 16-byte unverified rows"}
LITERALS = {0x93a179: b"Err", 0x93a177: b"Ok", 0x46e7c4: b"(", 0x46e7c5: b"(\n",
            0x46e7c2: b",\n", 0x46e84d: b")", 0x46eadc: b"[", 0x46e84e: b"]"}
TABLES = {PAD: [("write_str", 0x1686bd0), ("write_char", 0x1686b70), ("write_fmt", 0x168aa10)],
          TX_ITEM: [("Debug", 0x4d99670)],
          ITEM: [("Debug", 0x5b08b00)]}


def compile_probe(out, crate, units):
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-O", "--edition=2024", "-Coverflow-checks=yes", "-Clto=thin",
                    f"-Ccodegen-units={units}", "-Csave-temps", "-Clinker=true", "--out-dir", out,
                    HERE / (crate+".rs")], check=True)
    defs = {}
    for path in out.glob(crate+".*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] == "SHN_UNDEF" or not sym["st_size"]:
                continue
            if sym.name.startswith("anon.") or "Debug$GT$3fmt" in sym.name:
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
    parent = 0x5a2e730
    ops = prior.insns(read(parent, fdes[parent]["end"]-parent), parent)
    if not ([i.address for i in ops if i.mnemonic == "call" and i.op_str == hex(BLOCK)] == [0x5a2e825, 0x5a2e95c]):
        raise AssertionError()
    if not (links[0x64a1908] == NUM and read(0x64a18f0, 24) == struct.pack("<QQQ", 0, 8, 8)):
        raise AssertionError()
    print("block parent", hex(parent), "numeric vtable slot 0x64a1908")
    # Previously compared first-party helpers. Their own unresolved fields stay open.
    for addr, packet, index in [(0x5a2d540, "RE-012-i3911-transport-fp-relocations-wave3", 0),
                                (0x5b08b00, "RE-001-i3914-l1-shared-relocations", 65)]:
        folder = Path("research/work-items") / packet
        row = json.loads((folder / "comparison.json").read_bytes())["records"][index]
        if not (addr == row["start"] and fdes[addr]["end"] == row["end"]):
            raise AssertionError()
        size = row["end"] - addr
        off = row["source_offset"]
        body = (folder / "placed.bin").read_bytes()[off:off+size]
        target = read(addr, size)
        if not (sha(body) == row["source_body_sha256"] and sha(target) == row["target_body_sha256"]):
            raise AssertionError()
        mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
        if not (all(i in mask or x == y for i, (x, y) in enumerate(zip(target, body, strict=True)))):
            raise AssertionError()
        print("prior child", hex(addr), size, "equal outside", len(mask), "operand bytes")
    if not (read(0x919ae8, 11) == b"ClientBlock" and read(0x919af8, 3) == b"txs"):
        raise AssertionError()
    owner = 0x4f0dd90
    ops = prior.insns(read(owner, fdes[owner]["end"]-owner), owner)
    for site, dst in [(0x4f0ddaf, 0x919ae8), (0x4f0ddf4, 0x919af8), (0x4f0ddfb, 0x649fe98)]:
        ins, = [i for i in ops if i.address == site]
        if not (ins.mnemonic == "lea" and prior.target(ins) == dst):
            raise AssertionError()
    if not (links[0x649feb0] == TXS):
        raise AssertionError()
    print("ClientBlock txs vtable slot 0x649feb0")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        results = compile_probe(Path(tmp) / "results", "i17res", 2)
        txs = compile_probe(Path(tmp) / "txs", "i17arc", 16)
    defs = results
    selected = {}
    for name, (obj, sec, n) in defs.items():
        if n != 516 or "Debug$GT$3fmt" not in name:
            continue
        err, ok, err2, ok2 = [child for r, child in refs(obj, sec) if r["r_info_type"] == 4]
        if not (err == err2 and ok == ok2):
            raise AssertionError()
        sizes = defs[err][2], defs[ok][2]
        a = {(596, 182): BLOCK, (12, 421): NUM}[sizes]
        if not (a not in selected):
            raise AssertionError()
        selected[a] = name
        if a == BLOCK:
            selected[LIST] = ok
            print("block error child miss", sizes[0], "vs", fdes[0x5a2d540]["end"] - 0x5a2d540)
        else:
            # The external report boundary is a stand-in. Check both adapter bodies independently.
            for child, addr in [(err, 0x4e392f0), (ok, 0x5615db0)]:
                co, cs, size = defs[child]
                target = read(addr, size)
                if not (addr+size == fdes[addr]["end"]):
                    raise AssertionError()
                mask = {i for r, _ in refs(co, cs) for i in range(r["r_offset"], r["r_offset"]+4)}
                if not (all(i in mask or x == y for i, (x, y) in enumerate(zip(target, cs.data(), strict=True)))):
                    raise AssertionError()
                print("numeric child", hex(addr), size, "equal outside", len(mask), "operand bytes")
            if not (links[0x64dfc18] == 0x14566a0):
                raise AssertionError()
            if not (prior.target(prior.insns(read(0x4e392f0, 12), 0x4e392f0)[-1]) == 0x64dfc18):
                raise AssertionError()
    selected[TXS], = [name for name, (_, _, n) in txs.items()
                      if n == 205 and "RF$T" in name and "Debug$GT$3fmt" in name]
    if not (set(selected) == set(LABELS)):
        raise AssertionError()
    rows, blob = [], b""
    for a in (BLOCK, NUM, LIST, TXS):
        defs = txs if a == TXS else results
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
        err, ok = (0x5a2d540, LIST) if a == BLOCK else (0x4e392f0, 0x5615db0)
        dests = ([0x46eadc, TX_ITEM if a == TXS else ITEM, 0x64dfa40, 0x46e84e] if a in (LIST, TXS) else
                 [0x93a179, 0x46e7c4, err, 0x93a177, 0x46e7c4, ok, 0x46e7c5, PAD, err,
                  0x46e7c5, PAD, ok, 0x46e7c2, 0x46e84d])
        fields = []
        for (r, sym), dest in zip(refs(obj, sec), dests, strict=True):
            kind = r["r_info_type"]
            if not (r["r_addend"] == -4):
                raise AssertionError()
            field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=sym, destination=dest)
            if dest in LITERALS:
                data = obj.get_section_by_name(sym).data() if sym.startswith(".rodata") else defs[sym][1].data()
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
            elif dest == 0x64dfa40:
                if not (kind == 9 and "DebugList5entry" in sym and links[dest] == 0x167e150):
                    raise AssertionError()
                field["relative_addend"] = links[dest]
            else:
                if not (kind == 4 and "Debug$GT$3fmt" in sym):
                    raise AssertionError()
                if not (defs[sym][2] == {LIST: 182, 0x5615db0: 421, 0x4e392f0: 12, 0x5a2d540: 596}[dest]):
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
    if not (blob[:516] == blob[516:1032] and selected[BLOCK] != selected[NUM]):
        raise AssertionError()
    for row, other in [(rows[0], rows[1]), (rows[1], rows[0])]:
        a = row["start"]
        try:
            check(a, blob[:516], other["relocations"], b"", read(a, 516), b"")
        except AssertionError as e:
            if not (str(e) == "destination"):
                raise AssertionError()
        else:
            raise AssertionError("accepted swapped result helpers")
    print("both cross-assignments rejected")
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
        w = dict(id=f"node115-result-debug-lists-{a:x}", component="foundation", target="node115",
                 dependency="rust-core", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"core Debug::fmt reference to {LABELS[a]} ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO Result and Vec Debug probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, formatter xrefs, child and vtable edges, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
