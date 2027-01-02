"""MIT. REDACT → PREDICT twice → compare with node #115 and test corruptions."""
import argparse
from copy import copy, deepcopy
import json
from pathlib import Path
import shutil
import struct
import tempfile

from predict import (ROOTS, archive, check, digest, dynamic, envelope, identifier, missing,
                     object_mask, predict, read, u, visible)
import byte_progress as bp
import capstone

HERE = Path(__file__).resolve().parent
PREFIX = Path("research/work-items/RE-009-i3910-libs34")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2)+"\n").encode()


def inputs():
    for line in (HERE / "INPUTS.sha256").read_text().splitlines():
        value, path = line.split("  ")
        check(digest(Path(path).read_bytes()) == value, "input changed " + path)


def source(row):
    ref = row["source"]
    check(ref["encoding"] == "binary", "binary source")
    length = row["length"] if "length" in row else row["end"]-row["start"]
    raw = Path(ref["path"]).read_bytes()[ref.get("offset", 0):][:length]
    check(len(raw) == length and digest(raw) == ref["body_sha256"], "source hash")
    fields = []
    if row.get("relocations"):
        pointer = row["relocations"]
        fields = json.loads(Path(pointer["path"]).read_bytes())
        for key in pointer["pointer"]:
            fields = fields[key]
    return raw, tuple((f["offset"], f.get("width", f.get("size"))) for f in fields)


def witnesses():
    rows = json.loads((HERE / "witnesses.json").read_bytes())
    return {int(a, 16): source(row) for a, row in rows.items()}


def blind(target, salt):
    image = copy(target)
    image._frames = {}
    image.fdes = {a: f for a, f in target.fdes.items() if a not in ROOTS}
    raw = bytearray(target.data)
    hdr = target.secs[".eh_frame_hdr"]["address"]
    starts = sorted(target.fdes)
    ranges = []
    for pc in ROOTS:
        f = target.fdes[pc]
        ranges += [(".text", pc, f["end"]-pc),
                   (".eh_frame", f["fde"], len(target._record_bytes(f["fde"]))),
                   (".eh_frame_hdr", hdr+12+8*starts.index(pc), 8)]
        if f["lsda"] is not None:
            ranges.append((".gcc_except_table", f["lsda"], (len(target.frame(pc)["lsda"])+3) & ~3))
    for section, va, length in ranges:
        off = target._offset(section, va)
        raw[off:off+length] = bytes([salt])*length
    image.data = bytes(raw)
    check(image._frames == {} and len(ranges) == 13, "redaction")
    return image


def equal(actual, expected, item):
    check(actual == expected, item)


def compare(target, codes, predicted, objects, priors):
    totals = dict(bytes=0, prior_raw_equal=0, prior_masked=0, prior_unmasked_equal=0,
                  placed_raw_equal=0, fields=0, field_bytes=0, fde=0, header=0, lsda=0)
    for pc, name in ROOTS.items():
        row = priors[hex(pc)]["row"]
        before, masks = source(row)
        obj = objects[name]
        src = bytes.fromhex(obj["code"])
        current = object_mask(obj)
        expected = current[:2] if name == "oid" else current
        check(masks == expected and u.same_code(src, current, before), "compiler versus prior")
        check(row["start"] == pc and row["end"] == target.fdes[pc]["end"] and
              row["component"] == "foundation" and row["target"] == "node115", "owner or extent")
        body = codes[pc]
        captured = target.body(pc, len(body))
        equal(body, captured, "placed code")
        equal(digest(captured), row["target_body_sha256"], "prior target digest")
        check(u.same_code(before, masks, body), "prior nonrelocations")
        prior_raw = sum(a == b for a, b in zip(before, body))
        item = predicted["functions"][name]
        frame = item["unwind"]
        info = target.fdes[pc]
        check(frame["cie"] == info["cie"] and frame["fde"] == info["fde"] and
              frame["lsda"] == info["lsda"], "metadata addresses")
        for field, sec in (("fde", ".eh_frame"), ("header", ".eh_frame_hdr"), ("lsda", ".gcc_except_table")):
            raw = bytes.fromhex(frame[field+"_hex"])
            if raw:
                equal(raw, read(target, sec, frame[field], len(raw)), field)
            totals[field] += len(raw)
        check(target.frame(pc)["cfa"].hex() == obj["cfi"] and
              target.frame(pc)["cie"].hex() == obj["cie"], "CIE and CFI")
        if "lsda" in obj:
            check(len(target.frame(pc)["sites"]) == obj["sites"] == 12 and
                  len(target.frame(pc)["lsda"]) == obj["parsed"] == 73, "landing pads")
        masked = sum(n for _, n in masks)
        nonrel = len(before)-masked
        item.update(id=row["id"], original_raw_equal=prior_raw, original_masks=len(masks),
                    original_nonrelocation_equal=nonrel, raw_equal=len(body), target_body_sha256=digest(captured))
        totals["bytes"] += len(body)
        totals["prior_raw_equal"] += prior_raw
        totals["prior_masked"] += masked
        totals["prior_unmasked_equal"] += nonrel
        totals["placed_raw_equal"] += len(body)
        totals["fields"] += len(current)
        totals["field_bytes"] += sum(n for _, n in current)
        print(f"{pc:#x}", name, "raw", prior_raw, "->", len(body), "old fields", len(masks),
              "regenerated", len(current), "fde", hex(frame["fde"]), "header", hex(frame["header"]))
    print("totals", totals)
    return totals


def reject(fn, reason):
    try:
        fn()
    except ValueError as e:
        check(reason in str(e), "unexpected rejection: " + str(e))
        return
    raise ValueError("mutation escaped: " + reason)


def mutations(expected, actual, name):
    equal(expected, actual, name)
    for i in range(len(actual)):
        changed = actual[:i] + bytes([actual[i] ^ 1]) + actual[i+1:]
        reject(lambda: equal(expected, changed, name), name)
    return len(actual)


def rela_records(image, result):
    methods = result["functions"]
    tx = methods["envelope"]["witnesses"]
    oid = methods["oid"]["witnesses"]
    slots = {field["destination"] for obj in methods.values() for field in obj["fields"]
             if field["kind"] == 9}
    slots.add(image.cies[methods["row"]["unwind"]["cie"]]["personality_slot"])
    slots.update((tx["bufmut"]+72, 0x64e1e58))
    for row in tx["typed"].values():
        slots.update(row["slots"])
    for base in (oid["slot"], oid["peer_slot"]):
        slots.update(range(base-160, base+96, 32))
    records = []
    by_slot = dynamic(image)
    for slot in sorted(slots):
        where, dest = by_slot[slot]
        expected = struct.pack("<QQq", slot, 8, dest)
        source = read(image, ".rela.dyn", where, 24)
        mutations(expected, source, "dynamic relocation")
        records.append(dict(record=where, slot=slot, addend=dest, kind=8, file_hex=source.hex()))
    return records


def controls(target, view, code, result, obj, witnesses):
    rows = result["functions"]
    counts = {"text": 0, "fde": 0, "header": 0, "lsda": 0}
    for pc, name in ROOTS.items():
        counts["text"] += mutations(code[pc], target.body(pc, len(code[pc])), "code")
        frame = rows[name]["unwind"]
        for key, sec in (("fde", ".eh_frame"), ("header", ".eh_frame_hdr"), ("lsda", ".gcc_except_table")):
            raw = bytes.fromhex(frame[key+"_hex"])
            if raw:
                counts[key] += mutations(raw, read(target, sec, frame[key], len(raw)), key)
        reject(lambda: equal(code[pc], target.body(pc+1, len(code[pc])), "shifted"), "shifted")
        reject(lambda: equal(code[pc], target.body(pc, len(code[pc])-1), "truncated"), "truncated")
    counts["rela_bytes"] = 24*len(result["relative"])
    sizes, hits, fresh = visible(view, obj, witnesses)
    edges = dynamic(view)
    # Change evidence before placement. Use a body-equivalent alias where possible.
    mutable = copy(view)
    mutable.data = bytearray(view.data)

    def patch(section, addr, value, fn, reason):
        at = mutable._offset(section, addr)
        old = mutable.data[at:at+len(value)]
        mutable.data[at:at+len(value)] = value
        reject(fn, reason)
        mutable.data[at:at+len(value)] = old

    def change_ref(pc, off, dest, fn, reason):
        patch(".text", pc+off, struct.pack("<i", dest-pc-off-4), fn, reason)

    change_ref(0x2de8f90, 145, 0x5b222f0, lambda: archive(mutable, obj, hits, fresh, edges), "Poll arms")
    alias = next(a for a in fresh["entries"] if a != 0x2312560)
    change_ref(0x232dff0, 1766, alias, lambda: archive(mutable, obj, hits, fresh, edges), "block builder")
    wrong = next(a for a in fresh["str_fmt"] if a != 0x5616320)
    change_ref(0x4aeb2f0, 3731, wrong, lambda: missing(mutable, obj, hits, fresh), "visitor inline")
    vtable = rows["oid"]["witnesses"]["peer_slot"]
    patch(".data.rel.ro", vtable-16, struct.pack("<Q", 16),
          lambda: identifier(mutable, obj, sizes, edges, fresh), "other vtable group")
    other = rows["oid"]["witnesses"]["neighbors"][0]["right"]
    old_byte = mutable.body(other, 1)[0]
    patch(".text", other, bytes([old_byte ^ 1]),
          lambda: identifier(mutable, obj, sizes, edges, fresh), "neighbor code")
    wrong = next(a for a in fresh["oid_fmt"] if a != 0x167b550)
    change_ref(0x16a1b60, 22, wrong, lambda: identifier(mutable, obj, sizes, edges, fresh), "display and fmt")
    swap = deepcopy(obj["envelope"])
    swap["fields"][2]["typed"] = swap["fields"][3]["typed"]
    reject(lambda: envelope(view, swap, edges), "route coverage")
    wrong_slot = rows["envelope"]["witnesses"]["typed"]["TxEip7702"]["slots"][0]
    old = edges[wrong_slot]
    edges[wrong_slot] = (old[0], 0x142dc20)
    reject(lambda: envelope(view, obj["envelope"], edges), "encoder pair")
    edges[wrong_slot] = old
    switch = rows["envelope"]["witnesses"]["switch"]
    patch(".rodata", switch+8, read(view, ".rodata", switch+12, 4),
          lambda: envelope(mutable, obj["envelope"], edges), "five-way")
    # A new external reference to the sole candidate invalidates the clone argument.
    edges[0x1234] = (0, 0x2306750)
    reject(lambda: archive(view, obj, hits, fresh, edges), "unreferenced map clone")
    counts.update(shifted=4, truncated=4, corrupt_witnesses=10)
    print("rejected", counts)
    return counts


def proposals(priors, code, records):
    body = b""
    windows = []
    labels = {"oid": "core::fmt::Debug for &const_oid::ObjectIdentifier (0x5c15220)",
              "evm_db": "serde missing evm_db via EvmDb::deserialize and rmp_serde::decode::Error (0x4e342b0)"}
    for a, name in ROOTS.items():
        old = priors[hex(a)]["row"]
        raw = code[a]
        row = {**old, "prior_candidate": old, "label": labels.get(name, old["label"]),
               "source_kind": "rustc 1.95.0 ThinLTO with disjoint #115 operand placement",
               "source": dict(path=str(PREFIX/"placed.bin"), encoding="binary",
                              offset=len(body), length=len(raw), body_sha256=digest(raw)),
               "evidence": str(PREFIX/"records.json"), "relocations": None,
               "boundary_basis": "Complete #115 FDE and post-ThinLTO FUNC with code, FDE, index and any LSDA withheld during placement"}
        windows.append(row)
        body += raw
    files = {"placed.bin": body, "records.json": encode(records)}
    pins = {str(PREFIX/name): digest(raw) for name, raw in files.items()}
    return files, dict(windows=windows, data_windows=[], evidence_sha256=pins)


def disassembly(codes, result):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows = ["function\tpc\tplaced_instruction\tmnemonic\toperands\tfield_offset\tkind\tdestination"]
    for start, name in ROOTS.items():
        fields = {start+f["offset"]: f for f in result["functions"][name]["fields"]}
        end = start
        for ins in md.disasm(codes[start], start):
            end = ins.address+ins.size
            column = ["-", "-", "-"]
            if any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                   for op in ins.operands):
                at = ins.address+ins.disp_offset
                destination = end+ins.disp
                check(ins.disp_size == 4 and at in fields, "RIP field")
            elif ins.mnemonic in ("call", "jmp") and ins.imm_size == 4:
                at = ins.address+ins.imm_offset
                destination = ins.operands[0].imm
                check(at in fields or start <= destination < start+len(codes[start]), "external branch")
            else:
                at = None
            if at in fields:
                field = fields.pop(at)
                check(destination == field["destination"], "decoded destination")
                column = [str(at-start), str(field["kind"]), hex(destination)]
            rows.append("\t".join([name, hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str, *column]))
        check(not fields and end == start+len(codes[start]), "complete disassembly")
    return ("\n".join(rows)+"\n").encode()


def registry(files, proposals):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for path in ("provenance/artifacts.json", u.TARGET):
            dest = root/path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
        (root/PREFIX).mkdir(parents=True)
        for name, raw in files.items():
            (root/PREFIX/name).write_bytes(raw)
        payload = dict(schema_version=1, targets={"node115": dict(path=u.TARGET, sha256=SHA)}, **proposals)
        (root/"candidate.json").write_bytes(encode(payload))
        result = bp.load_coverage(root, "candidate.json", [{"id": "foundation", "artifact": "node115"}])
        totals = result["totals"]["node115"]
        check(totals["bytes"] == totals["raw_equal_bytes"] == 974 and totals["relocation_bytes"] == 0 and
              totals["raw_equal_windows"] == 4, "isolated registry")
        print("isolated registry", totals)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--proposal", type=Path)
    parser.add_argument("--registry", action="store_true")
    args = parser.parse_args()
    inputs()
    check(u.SHA256 == SHA, "target pin")
    target = u.load_target()
    print("target", u.TARGET, SHA, "static")
    data = (HERE / "compiler.json").read_bytes()
    print("capstone", capstone.__version__)
    print("compiler", digest(data))
    obj = json.loads(data)
    proofs = witnesses()
    fields, output = predict(blind(target, 0xa5), obj, proofs)
    view = blind(target, 0x5a)
    alternate = predict(view, obj, proofs)
    equal((fields, output), alternate, "filler affected predictions")
    print("both redactions agree, registered witnesses", len(proofs))
    priors = json.loads((HERE/"prior.json").read_bytes())
    output["target_sha256"] = SHA
    output["compiler_sha256"] = digest(data)
    output["totals"] = compare(target, fields, output, obj, priors)
    output["relative"] = rela_records(view, output)
    output["controls"] = controls(target, view, fields, output, obj, proofs)
    files, rows = proposals(priors, fields, output)
    proof = disassembly(fields, output)
    if args.write:
        (HERE/"disassembly.tsv").write_bytes(proof)
    equal((HERE/"disassembly.tsv").read_bytes(), proof, "decoded proof")
    print("disassembly.tsv", digest(proof))
    for name, raw in files.items():
        if args.write:
            (HERE/name).write_bytes(raw)
        equal((HERE/name).read_bytes(), raw, "replay " + name)
        print(name, digest(raw), len(raw))
    if args.proposal:
        if args.write:
            args.proposal.write_bytes(encode(rows))
        equal(json.loads(args.proposal.read_bytes()), rows, "replacement rows")
    if args.registry:
        registry(files, rows)


if __name__ == "__main__":
    main()

