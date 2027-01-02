"""Static check of the service cancellation graph from batch 11's clean-room Rust."""
import csv
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess

import capstone
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_270_0238(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BATCH = HERE.with_name("RE-015-node115-info-api-identity-batch-11")
b = runpy.run_path(str(BATCH / "verify.py"))
prior = b["batch10"]
check, sha = b["require"], b["sha"]
BUILD = ROOT / "work/whole-info-build"
DROP = 0x29EBCA0
# Fixed placements checked independently by full FDE comparisons below.
NAMES = {
    DROP: "mylib..Service..handle..",
    0x29E9B80: "mylib..Service..user_role..",
    0x29E9C80: "mylib..Service..auction..",
    0x29E1C90: "core..pin..Pin$LT$alloc..boxed..Box",
    0x29E9E00: "mylib..small_vault_summaries..",
    0x29EA1E0: "mylib..Service..combined..",
    0x29EED70: "myinner..types..InfoRequest$GT$",
    0x29F2E20: "myinner..types..Body$GT$",
}
TABLES = {DROP: (0x600A70, 56), 0x29EED70: (0x600E60, 44)}
EXTERNAL = {"_Unwind_Resume": (4, 0x63F0A50), "_rjem_sdallocx": (9, 0x64DF4A0)}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def rebuild():
    doc = json.loads((BATCH / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_270_0238)
    check(doc["sources"] == {p: sha((BATCH / p).read_bytes()) for p in b["SOURCES"]}, "sources")
    env = dict(os.environ, CARGO_TARGET_DIR=str(BUILD), CARGO_BUILD_JOBS="2",
               RUSTFLAGS="--cap-lints=allow")
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print("batch11/harness", *b["BUILD"])
    subprocess.run(b["BUILD"], cwd=BATCH / "harness", env=env, check=True)
    matches = []
    for path in (BUILD / "release/deps").glob("mybin-*.o"):
        data = path.read_bytes()
        if data.startswith(b"\x7fELF") and b"drop_in_place$LT$mylib..Service..handle.." in data:
            obj = ELFFile(io.BytesIO(data))
            if any("drop_in_place$LT$mylib..Service..handle.." in s.name
                   for s in obj.iter_sections() if s.name.startswith(".text.")):
                matches.append(obj)
    check(len(matches) == 1, "one service object (use an empty work/whole-info-build)")
    obj = matches[0]
    sections = {}
    for va, key in NAMES.items():
        section, = [s.name for s in obj.iter_sections() if s.name.startswith(".text.")
                    and "drop_in_place$LT$" + key in s.name and s.data_size == frames[va]["end"] - va]
        sections[va] = section
    return obj, sections


def relocations(obj, section):
    rel = obj.get_section_by_name(".rela" + section)
    for row in rel.iter_relocations():
        sym = obj.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"])
        check(sym["st_value"] == 0, "symbol base")
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield row["r_offset"], row["r_info_type"], row["r_addend"], name


def verify_body(obj, sections, va, read, report):
    section = sections[va]
    source = obj.get_section_by_name(section).data()
    target = read(va, len(source))
    ins = list(decoder.disasm(target, va))
    starts = {i.address for i in ins}
    check(ins[-1].address + ins[-1].size == frames[va]["end"], "full decode")
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.mnemonic != "jmp":
            check(i.operands[0].imm in starts, "conditional edge")
    bindings = {name: (4, address) for address, name in sections.items()}
    bindings.update(EXTERNAL)
    table = section.replace(".text.", ".rodata.", 1)
    if va in TABLES:
        base, count = TABLES[va]
        bindings[table] = (2, base)
        check(obj.get_section_by_name(table).data_size == 4 * count, "table size")
        entries = list(relocations(obj, table))
        check(len(entries) == count, "table entries")
        for idx, (off, kind, add, name) in enumerate(entries):
            check((off, kind, name) == (4 * idx, 2, section), "table relocation")
            dest = va + add - off
            check(dest in starts and base + struct.unpack("<i", read(base + off, 4))[0] == dest,
                  "jump destination")
    placed = bytearray(source)
    masks, edges = [], []
    for off, kind, add, name in relocations(obj, section):
        expected, dest = bindings[name]
        check(kind == expected and add == -4, "relocation type/addend")
        inst, = [i for i in ins if i.address + i.size == va + off + 4]
        check(inst.mnemonic in (("lea",) if kind == 2 else ("jmp", "call")), "operand")
        struct.pack_into("<i", placed, off, dest + add - (va + off))
        masks.append(dict(offset=off, kind=kind, addend=add, width=4))
        edges.append(f"{off}:{kind}->{dest:x}")
    check(placed == target, "placed body")
    stats = b["compare"](source, target, masks)
    check(stats["relocation_qualified"], "outside relocations")
    lsda = frames[va].get("lsda")
    ex = obj.get_section_by_name(section.replace(".text.", ".gcc_except_table.", 1))
    check(bool(lsda) == bool(ex), "LSDA presence")
    sites = []
    if lsda:
        sites = prior.call_sites(ex.data())
        check(sites == prior.call_sites(read(lsda, 128)), "landing pads")
        check(all(not pad or va + pad in starts for _, _, pad, _ in sites), "pad boundary")
    if report:
        print(hex(va), NAMES[va], len(source), "raw", stats["raw_equal_bytes"],
              "placed", sha(placed), "LSDA", sites)
        print(" ", *edges, "raw_diff", [j for j, (x, y) in enumerate(zip(source, target)) if x != y])
    return len(source), stats["raw_equal_bytes"], len(masks), len(sites)


def reconcile(drops, polls):
    # Historical map and catalogue are context only. Never use them to select body bounds.
    path = HERE.with_name("RE-015-node115-info-api-mapped-inventory") / "inventory.tsv"
    with path.open() as f:
        owned = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")
                 if r["ownership_class"] == "info_api_owned"}
    check(all(frames[a]["end"] == int(r["end"], 16) for a, r in owned.items()), "map bounds")
    windows = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_text(), object_pairs_hook=_strict_object_pairs_270_0238)["windows"]
    covered = {w["start"]: w for w in windows if w["target"] == "node115"
               and w["start"] in frames and w["end"] == frames[w["start"]]["end"]}
    api = {a for a, w in covered.items() if w["component"] == "info-api"}
    missing = owned.keys() - covered.keys()
    print("mapped", len(owned), "api overlap", len(api & owned.keys()), "other",
          [(hex(a), covered[a]["component"]) for a in sorted(owned.keys() & covered.keys() - api)])
    print("unregistered", len(missing), sum(frames[a]["end"] - a for a in missing),
          "bytes; bracket-only", sum(owned[a]["sources"] == "bracketed_residual" for a in missing))
    for label, group in [("poll", polls), ("drop", drops), ("proof", NAMES.keys())]:
        print(label, "without full relocation-qualified window",
              [hex(a) for a in sorted(group) if not covered.get(a, {}).get("relocation_qualified")])


def consumers(node):
    # Require the previously compared handler and poll bodies, including their relocations.
    for batch, path in [(vars(prior), prior.HERE), (b, BATCH)]:
        doc = json.loads((path / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_270_0238)
        batch["check"](doc, (path / "bodies.bin").read_bytes(), node)
    call, = decoder.disasm(node.read(0x2E412FD, 5), 0x2E412FD)
    check(prior.START <= call.address < prior.END and call.mnemonic == "call" and
          call.operands[0].imm == DROP, "handler cleanup")
    print("handler", hex(call.address), "->", hex(DROP))
    poll = node.read(b["START"], b["END"] - b["START"])
    targets = {b["linked"](poll, r) for r in doc["records"][0]["relocations"]}
    check(set(NAMES) - {DROP, 0x29F2E20} <= targets, "shared poll/drop helpers")
    rela = next(s for s in node.sections if s["name"] == ".rela.dyn")
    relative = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", node.data[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8}
    check(relative[0x64DF4A0] == 0x635DE30 and 0x635DE30 in frames, "allocator slot")
    tables = {int(a, 16) for a in doc["records"][0]["vtables"]}
    drops = {relative[a] for a in tables}
    polls = {relative[a + 24] for a in tables}
    check(len(drops) == 10 and len(polls) == 48 and (drops | polls) <= frames.keys(),
          "query vtable slots")
    print("48 query vtables; drop:poll",
          " ".join(f"{relative[a]:x}:{relative[a+24]:x}" for a in sorted(tables)))
    reconcile(drops, polls)
    plt = next(decoder.disasm(node.read(0x63F0A50, 16), 0x63F0A50))
    check(plt.mnemonic == "jmp" and plt.address + plt.size + plt.disp == 0x64EE178, "PLT jump")
    elf = ELFFile(io.BytesIO(node.data))
    rel = elf.get_section_by_name(".rela.plt")
    ent, = [r for r in rel.iter_relocations() if r["r_offset"] == 0x64EE178]
    check(ent["r_info_type"] == 7 and elf.get_section(rel["sh_link"]).get_symbol(
        ent["r_info_sym"]).name == "_Unwind_Resume", "PLT import")
    print("poll shares six direct helpers; 64df4a0 -> 635de30; 63f0a50 -> 64ee178 -> _Unwind_Resume")


if __name__ == "__main__":
    node = b["Node"]()
    print("node115", b["SHA"])
    frames = {r["start"]: r for r in prior.eh_frame_records(node.data)[1]}
    consumers(node)
    obj, sections = rebuild()
    rows = [verify_body(obj, sections, va, node.read, True) for va in NAMES]
    for address, reason in [(DROP, "placed body"), (DROP + 62, "placed body"),
                            (0x600A70, "jump destination"), (frames[DROP]["lsda"] + 10, "landing pads")]:
        def corrupt(va, size):
            data = bytearray(node.read(va, size))
            if va <= address < va + size:
                data[address - va] ^= 1
            return bytes(data)

        try:
            verify_body(obj, sections, DROP, corrupt, False)
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print("rejected", hex(address), reason)
        else:
            raise AssertionError("accepted corruption")
    print("PASS bytes raw_equal relocations call_sites", *map(sum, zip(*rows)))
