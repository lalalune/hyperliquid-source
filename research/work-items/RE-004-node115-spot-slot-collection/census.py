"""RE-004 #3908. Spot owner slot-index to ID collection, static comparison."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SIBLING = HERE.with_name("RE-004-node115-perp-twap-trigger")
spec = importlib.util.spec_from_file_location(
    "spot_iterator", HERE.with_name("RE-004-node115-spot-iterator-compiled") / "census.py")
iterator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iterator)
base = iterator.base
check, sha, read = iterator.check, iterator.sha, iterator.read
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re004-spot-slots-"
START, END = 0x22bb2f0, 0x22bb871
CONVERT = 0x23e0c90
RESUME = 0x63f0a50
LOC = {0x642fbc0: (534, 47), 0x642e318: (161, 36)}
GOT = {0x64df480: ("_rjem_malloc", 0x6355830), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
       0x64df830: ("unwrap_failed", 0x1680c10), 0x64df498: ("handle_error", 0x141e264),
       0x64e4df0: ("driftsort_main", 0x4f3b740)}
DIRECT = {0x231e050: "do_reserve_and_handle", 0x243c310: "bulk_build_from_sorted_iter",
          RESUME: "_Unwind_Resume"}
DEST = [0x64df480, 0x231e050, 0x64df4a0, 0x243c310, 0x642fbc0, 0x64df830,
        0x642fbc0, 0x64df830, 0x642e318, 0x64df830, 0x64df498, 0x64e4df0, 0x64df4a0, RESUME]


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str((HERE / f).relative_to(ROOT)) for f in ("bodies.bin", "census.json")]
    r, = records
    check((r["start"], r["end"], r["relocation_qualified"]) == (START, END, True), "extent")
    window = dict(id=WINDOW_PREFIX + f"{START:x}", component="assets", target="node115",
                  label="Spot order snapshot, skip vacant and excluded slab slots and collect ordered IDs",
                  start=START, end=END, target_body_sha256=r["target_body_sha256"],
                  source=dict(path=code, offset=0, length=END-START, encoding="binary",
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE and ThinLTO STT_FUNC with matching CFI and LSDA",
                  evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})


def bind(im, obj, objects, dest, rel):
    kind, addend, sym = rel
    label = sym.name or obj.get_section(sym["st_shndx"]).name
    check(addend == -4, "addend")
    edge = dict(label=label, destination=hex(dest))
    if dest in LOC:
        check(kind == 2 and "anon." in label, "location relocation")
        loc = im.location(dest, im.relative())
        check(loc == ("library/alloc/src/collections/btree/navigate.rs", *LOC[dest]), "location")
        data = base.contents(obj, sym, objects)
        check(data[8:24] == read(im, dest+8, 16), "source location length and coordinates")
        edge["location"] = loc
    elif dest in GOT:
        role, va = GOT[dest]
        check(kind == 9 and role in label and im.relative()[dest] == va, "GOT role")
        edge["resolved"] = hex(va)
    else:
        check(kind == 4 and DIRECT[dest] in label, "direct role")
        if dest == RESUME:
            base.bind(im, obj, objects, dest, rel)
        else:
            edge["extent"] = im.exact_fde(dest)
    return edge


def twins(im, body, masks):
    # Search all .text, including unindexed starts, allowing only the actual RELA fields.
    va, data = im.text_bytes()
    offsets = [m["offset"] for m in masks]
    spans = list(zip([0]+[x+4 for x in offsets], offsets+[len(body)]))
    a, b = max(spans, key=lambda p: p[1]-p[0])
    hits = []
    pos = data.find(body[a:b])
    while pos != -1:
        j = pos-a
        if j >= 0 and all(data[j+l:j+h] == body[l:h] for l, h in spans):
            hits.append(hex(va+j))
        pos = data.find(body[a:b], pos+1)
    return hits


def compare(im, objects, obj, name, f):
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    sec = obj.get_section(sym["st_shndx"])
    body = sec.data()
    check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
          and sec.name == ".text." + name and sym["st_size"] == len(body) == END-START,
          "STT_FUNC extent")
    target = read(im, START, len(body))
    a, b = base.decode(target, START), base.decode(body, 0)
    check([i.address-START for i in a] == [i.address for i in b], "instruction starts")
    offsets = {i.address for i in b}
    refs = base.references(obj, name)
    check(len(refs) == obj.get_section_by_name(".rela"+sec.name).num_relocations() == len(DEST),
          "relocation count")
    masks, edges, branches = [], [], []
    for i in b:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in offsets,
                  "internal branch")
            branches.append([i.address, i.mnemonic, i.operands[0].imm])
        if i.mnemonic == "call" and i.operands[0].type == cs.x86.X86_OP_IMM:
            off, size = i.address+i.imm_offset, i.imm_size
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                 for op in i.operands):
            off, size = i.address+i.disp_offset, i.disp_size
        else:
            check(i.mnemonic != "call", "unknown indirect call")
            continue
        check(size == 4 and off+4 == i.address+i.size and body[off:off+4] == bytes(4), "operand")
        rel = refs.pop(off)
        edge = bind(im, obj, objects, DEST[len(edges)], rel)
        edges.append(dict(site=hex(START+i.address), **edge))
        masks.append(dict(offset=off, width=4, kind=rel[0], addend=rel[1]))
    check(not refs, "unused relocation")
    stats = base.compare(body, target, masks)
    check(stats["relocation_qualified"], "unmasked differences")
    placed = bytearray(body)
    for m, dest in zip(masks, DEST, strict=True):
        off = m["offset"]
        struct.pack_into("<i", placed, off, dest+m["addend"]-START-off)
    check(placed == target, "placement")
    for n in range(len(body)):
        changed = bytearray(target)
        changed[n] ^= 1
        check(changed != placed, "accepted mutation")
    hits = twins(im, body, masks)
    check(hits == [hex(START)], "matching extents")
    return body, dict(**f, **stats, name=name, source_offset=0, masked_text_hits=hits,
                      source_body_sha256=sha(body), target_body_sha256=sha(target),
                      relocations=masks, edges=edges, instructions=len(a), branches=branches,
                      unwind=iterator.frames(im, obj, f, name), rejected_single_bit_changes=len(body))


def run(path):
    im = base.ref.x.load_image(expected=DIGEST)
    f, = [r for r in base.eh_frame_records(im.blob, im.sections)[1] if r["start"] == START]
    check(im.exact_fde(START) == (START, END), "collector FDE")
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in path.glob("probe.probe*.rcgu.o")]
    obj, name = next((o, s.name[6:]) for o in objects for s in o.iter_sections()
                     if s.name.startswith(".text.") and "BTreeSet" in s.name and "9from_iter" in s.name
                     and s.data_size > 700)
    body, rec = compare(im, objects, obj, name, f)
    rec["callers"] = base.callers(im, START, [0x23e0c01, 0x23e0e61, 0x23e38ba, 0x23f657d])
    return body, dict(target=DIGEST, captured_binary_executed=False, records=[rec])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    bodies, report = run(args.directory)
    for file, data in [("bodies.bin", bodies), ("census.json", (json.dumps(report, indent=2,
                        sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
        print(file, sha(data))
    row, = report["records"]
    print(hex(START), row["bytes"], "bytes,", row["instructions"], "instructions,",
          row["raw_equal_bytes"], "raw equal,", len(row["relocations"]), "relocations,",
          row["rejected_single_bit_changes"], "changes rejected")
