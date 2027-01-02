"""Distinguish adjacent four-byte fields collected beside 20-byte L1Map keys."""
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
START, TREE = 0x5b9e0c0, 0x5133b60
CALLER = 0x4fbe360
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
       0x64df4a0: ("_rjem_sdallocx", 0x635de30)}
RESUME, RESERVE = 0x63f0a50, 0x5963a10


def layout(body):
    ops = prior.insns(body, 0)
    lengths = {i.operands[-1].mem.disp for i in ops if i.mnemonic == "movzx" and "word ptr" in i.op_str}
    if not (lengths == {0x194, 0x196}):
        raise AssertionError()
    if not (any(i.mnemonic == "add" and i.op_str == "rax, 0xb8" for i in ops)):
        raise AssertionError()
    if not (any(i.mnemonic == "shl" and i.op_str == "rdx, 4" for i in ops)):
        raise AssertionError()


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
    defs = {s.name: (o, s) for o, s in symbols(out, "fields.fields.*.rcgu.o")}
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
        layout(helper)
        if not (len(helper) == cs["st_size"] == 520):
            raise AssertionError()
        projections = [i.operands[1].mem.disp for i in prior.insns(sec.data(), 0)
                       if i.mnemonic == "mov" and "dword ptr [rdx +" in i.op_str]
        off, repeat = projections
        if not (off == repeat and off not in candidates):
            raise AssertionError()
        candidates[off] = (obj, sym, child, helper)
    if not (candidates.keys() == {8, 12}):
        raise AssertionError()
    linked = Path("research/work-items/RE-002-node115-wave20-mono-link/linked-code.bin").read_bytes()
    a, tree = START, TREE
    fde = fdes[a]
    end, lsda = fde["end"], fde["lsda"]
    if not (fde["section"] == ".text" and lsda == 0x3fa674 and ledger[a] == end == a+883):
        raise AssertionError()
    if not (fdes[CALLER]["end"] == 0x4fbebda):
        raise AssertionError()
    ops = prior.insns(read(CALLER, fdes[CALLER]["end"]-CALLER), CALLER)
    calls = {i.address: prior.target(i) for i in ops if i.mnemonic == "call" and i.op_str.startswith("0x")}
    callers = [pc for pc, addr in calls.items() if addr == a]
    if not (callers == [0x4fbe67d, 0x4fbe920]):
        raise AssertionError()
    if not ([pc for pc, addr in calls.items() if addr == 0x4dbfa80] == [0x4fbe68c, 0x4fbe932]):
        raise AssertionError()
    if not (fdes[tree]["end"] == tree+552):
        raise AssertionError()
    target_tree = read(tree, 552)
    if not (target_tree == linked[244875:244875+552]):
        raise AssertionError()
    layout(target_tree)
    obj, sym, child, helper = candidates[8]
    print(hex(a), "caller", hex(CALLER), [hex(c) for c in callers], "tree", hex(tree))
    print("next local miss", len(helper), "vs", len(target_tree), "Wave 20 linked match", sha(target_tree))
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
    other, control, sibling, _ = candidates[12]
    bad = other.get_section(control["st_shndx"]).data()
    if not (sibling == child and len(bad) == len(raw) == control["st_size"]):
        raise AssertionError()
    diff = [i for i, (x, y) in enumerate(zip(raw, bad)) if x != y]
    if not (diff == [0x86, 0x253]):
        raise AssertionError()
    try:
        check(a, bad, fields, table, native, exception)
    except AssertionError as error:
        if not (str(error) == "instruction"):
            raise AssertionError()
    else:
        raise AssertionError("accepted adjacent field")
    print("adjacent field rejected", [hex(i) for i in diff], sha(bad))
    rows = [dict(start=a, end=end, fde=fde["fde"], source_offset=0, symbol=sym.name,
                 target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                 relocations=fields, lsda_va=lsda, lsda=table.hex(), caller=CALLER, calls=callers,
                 tree=tree, next_symbol=child, local_next_sha256=sha(helper),
                 target_next_sha256=sha(target_tree), local_next_size=len(helper),
                 control_symbol=control.name, control_sha256=sha(bad), control_diff=diff)]
    return raw, dict(target_sha256=prior.SHA, records=rows)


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
        w = dict(id=f"node115-map-field-collect-{a:x}", component="foundation", target="node115",
                 dependency="rust-alloc", start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"alloc Vec::from_iter L1Map 20-byte key and 4-byte field at value +8 ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO L1Map field projection probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, two calls in 0x4fbe360, tree layout and LSDA, equal-size compiler symbol",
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
