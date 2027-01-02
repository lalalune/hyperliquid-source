"""Check the sampler key collector and its excluded twin against compiler output."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(Path("research/work-items") / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
START, TREE = 0x5b926e0, 0x51360a0
TWIN, PARENT = 0x5b70cf0, 0x5b2a130
CALLS = [0x5b2a51a, 0x5b2a662]
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
       0x64df4a0: ("_rjem_sdallocx", 0x635de30)}
RESUME, RESERVE = 0x63f0a50, 0x5963a10


def layout(body):
    ops = prior.insns(body, 0)
    key, = [i.operands[-1].mem.scale for i in ops if i.mnemonic == "lea"
            and i.op_str.startswith("rax,") and i.operands[-1].mem.scale == 4]
    base, = [i.operands[1].imm for i in ops if i.mnemonic == "add" and i.op_str == "rax, 0x110"]
    counts = [i.operands[-1].mem.disp for i in ops if i.mnemonic == "movzx" and "word ptr" in i.op_str]
    strides = [i.operands[-1].mem.scale for i in ops if i.mnemonic == "lea" and i.operands[-1].mem.scale > 1]
    if not (strides[-3:] == [4, 2, 8]):
        raise AssertionError()
    return key, base, max(counts)


def symbols(out, pattern, folder="obj"):
    for path in (out / folder).glob(pattern):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                yield obj, s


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
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    plt = elf.get_section_by_name(".rela.plt")
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    if not ([elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name
            for r in plt.iter_relocations() if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    defs = {s.name: (o, s) for o, s in symbols(out, "i17keys.i17keys.*.rcgu.o")}
    candidates = {}
    for name, (obj, sym) in defs.items():
        if "SpecFromIter" not in name or "9from_iter" not in name:
            continue
        sec = obj.get_section(sym["st_shndx"])
        rel = obj.get_section_by_name(".rela" + sec.name)
        syms = obj.get_section(rel["sh_link"])
        first = next(rel.iter_relocations())
        child = syms.get_symbol(first["r_info_sym"]).name
        if not ("btree..map..Iter" in child and "4next" in child):
            raise AssertionError()
        co, cs = defs[child]
        helper = co.get_section(cs["st_shndx"]).data()
        shape = layout(helper)
        if not (shape not in candidates and len(helper) == cs["st_size"] == 502):
            raise AssertionError()
        candidates[shape] = (obj, sym, child, helper)
    a, tree, lsda = START, TREE, 0x3f9bac
    fde = fdes[a]
    end = fde["end"]
    if not (fde["section"] == ".text" and fde["lsda"] == lsda and ledger[a] == end == a+690):
        raise AssertionError()
    if not (TWIN not in ledger):
        raise AssertionError()
    ops = prior.insns(read(PARENT, fdes[PARENT]["end"]-PARENT), PARENT)
    if not ([i.address for i in ops if i.mnemonic == "call" and i.op_str == hex(a)] == CALLS):
        raise AssertionError()
    for site in CALLS:
        free, = [i for i in ops if i.address == site+26]
        if not (free.mnemonic == "call" and prior.target(free) == 0x64df4a0):
            raise AssertionError()
    for addr, size, packet, start in [
            (tree, 534, "sysroot-imports-link", 1037733),
            (RESERVE, 142, "sort-reverse-link", 252537)]:
        if not (fdes[addr]["end"] == addr+size):
            raise AssertionError()
        linked = HERE.parent / ("RE-002-node115-" + packet) / "linked-code.bin"
        body = linked.read_bytes()[start:start+size]
        actual = read(addr, size)
        if addr == tree:
            for off, loc, line, column in [(507, 0x64a3718, 534, 47), (522, 0x64a2068, 161, 36)]:
                if not (body[off:off+4] == bytes(4)):
                    raise AssertionError()
                if not (addr + off + 4 + struct.unpack_from("<i", actual, off)[0] == loc):
                    raise AssertionError()
                if not (links[loc] == 0x43a956):
                    raise AssertionError()
                if not (struct.unpack("<QII", read(loc+8, 16)) == (95, line, column)):
                    raise AssertionError()
                if not (read(links[loc], 95) == (
                    b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs")):
                    raise AssertionError()
                print("tree PC32", off, hex(loc), "navigate.rs", line, column)
            if not (body[:507] == actual[:507] and body[511:522] == actual[511:522] and body[526:] == actual[526:]):
                raise AssertionError()
        else:
            if not (body == actual):
                raise AssertionError()
        print("linked helper", hex(addr), size, sha(read(addr, size)))
    target_tree = read(tree, 534)
    if not (list(candidates) == [layout(target_tree)] == [(4, 0x110, 0x13e)]):
        raise AssertionError()
    obj, sym, child, helper = candidates[layout(target_tree)]
    if not (sym["st_info"]["bind"] == "STB_LOCAL"):
        raise AssertionError()
    print(hex(a), "sampler calls", [hex(c) for c in CALLS], "tree", hex(tree), layout(target_tree))
    print("next local miss", len(helper), "vs", len(target_tree))
    rows, blob = [], b""
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    if not (sym["st_value"] == 0 and sym["st_size"] == len(raw) == end-a):
        raise AssertionError()
    table = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
    if not (len(table) == 24):
        raise AssertionError()
    rels = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    targets = [tree, 0x64df498, 0x64df480, tree, RESERVE, 0x64df498, 0x64df4a0, RESUME]
    for r, dest in zip(rels.iter_relocations(), targets, strict=True):
        name = syms.get_symbol(r["r_info_sym"]).name
        kind = 9 if dest in GOT else 4
        if not (r["r_info_type"] == kind and r["r_addend"] == -4):
            raise AssertionError()
        if dest == tree:
            if not (name == child):
                raise AssertionError()
        elif dest in GOT:
            if not (GOT[dest][0] in name):
                raise AssertionError()
        elif dest == RESERVE:
            if not ("do_reserve_and_handle" in name):
                raise AssertionError()
        else:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        field = dict(offset=r["r_offset"], width=4, kind=kind, addend=-4, symbol=name, destination=dest)
        if dest in GOT:
            if not (links[dest] == GOT[dest][1]):
                raise AssertionError()
            field["relative_addend"] = GOT[dest][1]
        fields.append(field)
    native = read(a, end-a)
    exception = read(lsda, len(table)) if lsda else b""
    metrics = check(a, raw, fields, table, native, exception)
    print(hex(a), hex(end), sha(raw), metrics, "LSDA", len(table))
    cases = [(0, "instruction"), (None, "extent")] + [(-1, "exception table")] * bool(lsda)
    cases.extend((r["offset"], "destination") for r in fields)
    for pos, reason in cases:
        bad, tmp = bytearray(native), bytearray(exception)
        if pos is None:
            bad.pop()
        elif pos == -1:
            tmp[4] ^= 1
        else:
            bad[pos] ^= 1
        try:
            check(a, raw, fields, table, bad, tmp)
        except AssertionError as e:
            if not (str(e) == reason):
                raise AssertionError()
        else:
            raise AssertionError("accepted corruption")
    print("rejected", len(cases), "mutations")
    rows.append(dict(start=a, end=end, fde=fde["fde"], source_offset=len(blob), symbol=sym.name,
                     target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                     relocations=fields, lsda_va=lsda, lsda=table.hex(), parent=PARENT, callers=CALLS,
                     tree=tree, shape=layout(helper), next_symbol=child, local_next_sha256=sha(helper),
                     target_next_sha256=sha(target_tree), local_next_size=len(helper)))
    blob += raw
    if not (fdes[TWIN]["end"] == TWIN+690 and fdes[TWIN]["lsda"] == 0x3f79d8):
        raise AssertionError()
    other = read(TWIN, 690)
    check(TWIN, raw, fields, table, other, read(0x3f79d8, len(table)))
    if not (other != native):
        raise AssertionError()
    print(hex(TWIN), "also matches including destinations and LSDA, excluded")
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
        w = dict(id=f"node115-sampler-map-keys-{a:x}", component="abci", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"alloc Vec::from_iter sampler L1Map four-byte key references ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO L1Map sampler key probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, two sampler call sites, tree layout and LSDA, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/dep-rust-alloc-02.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
