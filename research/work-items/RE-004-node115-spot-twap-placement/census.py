"""RE-004 #3908. Resolve spot TWAP object operands and check entire FDEs."""
import argparse
from collections import Counter
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SIBLING = HERE.with_name("RE-004-node115-perp-twap-trigger")
BASE = HERE.with_name("RE-004-node115-spot-twap-compiled")
sys.path.insert(0, str(BASE))
import compare as prior
from compare import check, ref, sha
from byte_progress import compare as metrics

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re004-spot-twap-placement-"


def build_delta(records, bodies_sha, census_sha):
    body, report = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"Spot TWAP {r['name']} view, key and quantity scaling ({r['start']:#x})",
                            component="assets", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=body, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=report,
                            relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, report: census_sha})


def matches(image, raw, fields):
    base, text = image.text_bytes()
    offsets = [m["offset"] for m in fields]
    spans = list(zip([0] + [o+4 for o in offsets], offsets + [len(raw)]))
    a, b = max(spans, key=lambda span: span[1]-span[0])
    pos = text.find(raw[a:b])
    hits = []
    while pos >= 0:
        start = pos-a
        if (0 <= start <= len(text)-len(raw) and
                all(text[start+x:start+y] == raw[x:y] for x, y in spans)):
            hits.append(hex(base+start))
        pos = text.find(raw[a:b], pos+1)
    return hits


def resolve(image, objects, frame, name, old, offset):
    va, end = frame["start"], frame["end"]
    check(image.exact_fde(va) == (va, end) and end == ref.FDE[va], "target bounds")
    section = ".text." + name
    obj, = [o for o in objects if o.get_section_by_name(section)]
    raw = obj.get_section_by_name(section).data()
    symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    check(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
          and obj.get_section(symbol["st_shndx"]).name == section
          and symbol["st_size"] == len(raw) == end-va, "source extent")
    target = ref.blob_at(image, va, len(raw))
    check(sha(target) == old["target_sha256"], "prior target")
    a, b = [prior.decode(data, base, old["instructions"]) for data, base in [(target, va), (raw, 0)]]
    check([i.address-va for i in a] == [i.address for i in b], "instruction starts")
    rels = prior.references(obj, name)
    fields, edges, branches = [], [], []
    for ins in b:
        if ins.group(cs.CS_GRP_JUMP):
            check(ins.operands[0].imm in {i.address for i in b}, "branch target")
            branches.append([ins.address, ins.mnemonic, ins.operands[0].imm])
        if ins.mnemonic == "call" and ins.operands[0].type == cs.x86.X86_OP_IMM:
            check(ins.imm_size == 4 and ins.bytes[0] == 0xe8, "call")
            off = ins.address + ins.imm_offset
        elif any(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                 for op in ins.operands):
            check(ins.modrm & 0xc7 == 5, "RIP addressing")
            off = ins.address + ins.disp_offset
        else:
            continue
        check(off+4 == ins.address+ins.size and raw[off:off+4] == bytes(4), "empty disp32")
        relocation = rels.pop(off)
        dest = va+off+4+struct.unpack_from("<i", target, off)[0]
        recorded = old["references"][len(edges)]
        check((hex(va+ins.address), hex(dest)) == (recorded["site"], recorded["destination"]),
              "prior edge")
        edge = prior.bind(image, obj, objects, dest, relocation)
        fields.append(dict(offset=off, width=4, kind=edge["kind"], addend=edge["addend"]))
        # The last PURR byte is addressed relative to the beginning of the literal.
        base = ref.PURR if dest == ref.PURR+8 else dest
        edges.append(dict(site=hex(va+ins.address), binding=hex(base), **edge))
    check(not rels and len(edges) == len(old["references"]), "relocation inventory")
    stats = metrics(raw, target, fields)
    check(stats["relocation_qualified"], "unplaced " + str(stats["non_relocation_difference_offsets"][:12]))
    placed = place(va, raw, target, fields, edges)
    negative = controls(va, raw, target, fields, edges)
    unwind = prior.unwind(image, obj, frame, name, a, b)
    check(unwind["target_lsda"] == unwind["source_lsda"], "LSDA")
    check(unwind["target_fde"][42:] == unwind["source_fde"][42:], "CFI")
    hits = matches(image, raw, fields)
    check(hex(va) in hits, "text scan")
    record = dict(**frame, **stats, name=name, source_offset=offset, instructions=len(a),
                  source_body_sha256=sha(raw), target_body_sha256=sha(target),
                  branches=branches, relocations=fields, edges=edges, unwind=unwind,
                  masked_text_hits=hits, **negative)
    record["copy_differences"] = twin_edges(image, record)
    return record, raw, placed


def twin_edges(image, row):
    # Inspect other masked hits only to rule out duplicate credit.
    result = {}
    for hit in row["masked_text_hits"]:
        va = int(hit, 16)
        if va == row["start"]:
            continue
        check(image.exact_fde(va) == (va, va+row["bytes"]), "copy extent")
        changes = []
        for field, edge in zip(row["relocations"], row["edges"], strict=True):
            off = field["offset"]
            dst = va+off+4+struct.unpack("<i", ref.blob_at(image, va+off, 4))[0]
            if hex(dst) == edge["destination"]:
                continue
            check(edge.get("bytes") == 2048 and sha(ref.blob_at(image, dst, 2048)) == edge["sha256"],
                  "copy reference")
            changes.append(dict(offset=off, destination=hex(dst), table_sha256=edge["sha256"]))
        result[hit] = changes
    return result


def place(va, raw, target, fields, edges):
    placed = bytearray(raw)
    for field, edge in zip(fields, edges, strict=True):
        off = field["offset"]
        check(raw[off:off+4] == bytes(4), "nonzero operand")
        struct.pack_into("<i", placed, off, int(edge["binding"], 16)+field["addend"]-va-off)
    check(placed == target, "placement")
    return placed


def controls(va, raw, target, fields, edges):
    for offset in range(len(raw)):
        damaged = bytearray(raw)
        damaged[offset] ^= 1
        try:
            place(va, damaged, target, fields, edges)
        except ValueError:
            continue
        raise AssertionError(f"accepted changed source byte at {offset}")
    for index, edge in enumerate(edges):
        changed = edges.copy()
        changed[index] = dict(edge, binding=hex(int(edge["binding"], 16)+1))
        try:
            place(va, raw, target, fields, changed)
        except ValueError:
            continue
        raise AssertionError(f"accepted moved binding {index}")
    try:
        metrics(raw[:-1], target, fields)
    except ValueError:
        return dict(rejected_byte_flips=len(raw), rejected_binding_changes=len(fields), rejected_short=True)
    raise AssertionError("accepted truncation")


def replay(image, inputs):
    cases = ref.edge_cases() + list(ref.random_cases(2000, ref.TRIGGER))
    native, rebuilt = ref.machine_for(image), ref.machine_for(image, inputs)
    counts, reference = Counter(), []
    for case in cases:
        expected = prior.observe(native, case)
        check(prior.observe(rebuilt, case) == expected, f"output {case.row()}")
        reference.append(expected)
        status = "ok" if expected[0] == "ok" else expected[1].split(":")[0]
        counts[f"{case.kind}:{status}"] += 1
    rejected = {}
    for at, value in ref.MUTATIONS:
        if at not in inputs:
            continue
        check(inputs[at] != value, "ineffective mutation")
        machine = ref.machine_for(image, {**inputs, at: value})
        for i, case in enumerate(cases):
            if prior.observe(machine, case) != reference[i]:
                rejected[hex(at)] = i
                break
        else:
            raise AssertionError("surviving mutation " + hex(at))
    check(len(rejected) == 20, "mutation count")
    reached = {hex(v): sum(v <= pc < ref.FDE[v] for pc in rebuilt.seen)
               for v in (ref.TRIGGER, ref.RUNNING)}
    return dict(cases=len(cases), outcomes=dict(counts), rejected=rejected, reached=reached)


def analyze(directory):
    image = ref.x.load_image(expected=DIGEST)
    facts = ref.static_checks(image)
    ref.tables(image)
    old = json.loads((BASE/"comparison.json").read_text())
    check(old["target"] == DIGEST, "previous target")
    frames = {f["start"]: f for f in prior.eh_frame_records(image.blob, image.sections)[1]
              if f["start"] in (ref.TRIGGER, ref.RUNNING)}
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
               sorted(directory.glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
    records, bodies, inputs = [], bytearray(), {}
    for name, va in [("trigger", ref.TRIGGER), ("running", ref.RUNNING)]:
        row, raw, placed = resolve(image, objects, frames[va], name, old[name], len(bodies))
        row["callers"] = facts["callers"][hex(va)]
        print(hex(va), len(raw), row["raw_equal_bytes"], len(row["relocations"]), row["masked_text_hits"])
        records.append(row)
        bodies.extend(raw)
        inputs.update({va+i: v for i, v in enumerate(placed)})
    bindings = {}
    for row in records:
        for edge in row["edges"]:
            check(bindings.setdefault(edge["symbol"], edge["binding"]) == edge["binding"],
                  "inconsistent symbol binding")
            for va, symbol in [(ref.SIZE_TABLE, "SIZE_DIVISORS"), (ref.PRICE_TABLE, "PRICE_DIVISORS")]:
                if edge["binding"] == hex(va):
                    check(symbol in edge["symbol"], "divisor table")
    tests = replay(image, inputs)
    print("Static cases", tests["cases"], "changed outcomes", len(tests["rejected"]))
    print("Source byte flips", sum(r["rejected_byte_flips"] for r in records),
          "binding changes", sum(r["rejected_binding_changes"] for r in records))
    return dict(target=DIGEST, records=records, replay=tests, captured_binary_executed=False), bytes(bodies)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    doc, bodies = analyze(args.objects)
    for file, data in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
        print(file, sha(data))
