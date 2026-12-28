"""Verify both registration map operations on the static Linux node #115."""
import argparse
import gc
import json
from pathlib import Path
from struct import unpack_from
import sys

import capstone as cs

HERE, ROOT = Path(__file__).resolve().parent, Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from byte_progress import compare
from capture import M, check, encode, extract, field, frame, native, raw, sha
from predict import Search
from callsites import callers, relocations, location, rodata

PACKET = "research/work-items/RE-009-i3910-treemap37/"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = {"insert": 0x153a130, "remove": 0x153aa70}
LENGTH = {"insert": 359, "remove": 314}


def checked_artifact(name, data, folder):
    if folder:
        (folder / name).write_bytes(data)
    else:
        check(data == (HERE / name).read_bytes(), "drift " + name)
    print("PASS", name, len(data), sha(data))


def hidden(fill):
    data = bytearray((ROOT / u.TARGET).read_bytes())
    check(sha(data) == TARGET == u.SHA256, "Linux node #115")
    text = next(s for s in u.sections(data) if s["name"] == ".text")
    for key, a in START.items():
        at, n = a + text["offset"] - text["address"], LENGTH[key]
        data[at:at+n] = bytes([fill])*n
    elf = u.Image(bytes(data), u.TARGET_NAMES)
    for key, a in START.items():
        n = LENGTH[key]
        check(elf.body(a, n) == bytes([fill])*n, "all roots hidden")
        del elf.fdes[a]
        check(not any(b < a+n and r["end"] > a for b, r in elf.fdes.items()), "no overlapping FDE")
    return elf


def predict(compiled, fill):
    search = Search(hidden(fill), compiled, START)
    bodies, plan = search.run()
    check(all(len(v) == LENGTH[k] for k, v in bodies.items()), "root sizes")
    print("PASS hidden", hex(fill), "plan", sha(encode(plan)))
    return bodies, plan


def history(entry, actual, fn):
    out = []
    a = entry["start"]
    while entry:
        check((entry["start"], entry["end"], entry["target_body_sha256"]) ==
              (a, a+len(actual), sha(actual)), "historical range")
        p, ref = entry["source"], entry["relocations"]
        blob = (ROOT / p["path"]).read_bytes()
        if p["encoding"] == "hex":
            blob = bytes.fromhex(blob.decode("ascii"))
        else:
            check(p["encoding"] == "binary", "source encoding")
        code = blob[p["offset"]:p["offset"]+len(actual)]
        check(sha(code) == p["body_sha256"], "historical bytes")
        fields = json.loads((ROOT / ref["path"]).read_text(encoding="utf-8"))
        for k in ref["pointer"]:
            fields = fields[k]
        check(all([f["offset"], f.get("kind", f.get("type")), f["addend"]] in
                  [v[:3] for v in fn["fields"]] and f.get("width", 4) == 4 for f in fields),
              "historical fields")
        result = compare(code, actual, fields)
        check(result["relocation_qualified"], "prior qualification")
        out.append(dict(path=p["path"], sha256=sha(code), fields=fields, result=result))
        entry = entry.get("prior_candidate")
    check(code == raw(fn), "unlinked historical and new compiler agreement")
    return out


def operands(dis, a, code, expressions):
    details = []
    pos = a
    for i in dis.disasm(code, a):
        check(i.address == pos, "instruction boundary")
        pos += i.size
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                k, width, target = i.disp_offset, i.disp_size, pos + op.mem.disp
            elif op.type == cs.CS_OP_IMM and (i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP)):
                if a < op.imm < a+len(code):
                    continue
                k, width, target = i.imm_offset, i.imm_size, op.imm
            else:
                continue
            check(width == 4, "rel32")
            details.append(dict(offset=i.address+k-a, pc=hex(i.address), dest=hex(target),
                                mnemonic=i.mnemonic, raw=i.bytes.hex()))
    check(pos == a+len(code), "complete decode")
    check([(r["offset"], r["dest"]) for r in details] ==
          [(v["offset"], v["destination"]) for v in expressions], "operand destinations")
    return details


def frame_evidence(t, a, fn):
    record = t.frame(a)
    actual = frame(record)
    expected = fn["unwind"]
    delta = (len(actual["cfa"])-len(expected["cfa"]))//2
    check(actual == expected and delta == 0, "unwind mismatch including padding")
    va = record["lsda_va"]
    result = dict(cfa_padding_delta=delta, fde=hex(record["fde"]), cie=hex(record["cie_va"]),
                  lsda=hex(va) if va is not None else None, comparison=frame(record))
    for kind, address in (("fde", record["fde"]), ("cie", record["cie_va"])):
        result[kind+"_raw_sha256"] = sha(t._record_bytes(address))
    if va is not None:
        off = t._offset(".gcc_except_table", va)
        data = t.data[off:off + len(record["lsda"])]
        check(data == record["lsda"], "LSDA with no adjusted type pointers")
        result["lsda_raw_sha256"] = sha(data)
    return result


def reject_alternatives(actual, plan, key):
    rejected = []
    for case in plan["alternatives"]:
        if case["key"] != key:
            continue
        variant = bytearray(actual)
        for at, value in zip(case["offsets"], case["bytes_at_fields"], strict=True):
            variant[at:at+4] = bytes.fromhex(value)
        check(sha(variant) == case["sha256"], "independent counterexample link")
        diff = compare(variant, actual, [])
        changed = set(diff["raw_difference_offsets"])
        ranges = [set(range(k, k+4)) for k in case["offsets"]]
        check(not diff["raw_equal"] and all(changed & block for block in ranges)
              and changed <= set.union(*ranges), "false alternative must change precisely these fields")
        rejected.append(dict(symbol=case["role"], substitute=case["substitute"], comparison=diff))
    # Flip one byte in every relocation field and one non-field byte separately.
    corruptions = [0] + [v["offset"] for v in plan["root_relocations"][key]]
    for at in corruptions:
        changed = bytearray(actual)
        changed[at] ^= 1
        negative = compare(changed, actual, [])
        check(not negative["relocation_qualified"] and negative["raw_difference_offsets"] == [at],
              "corruption detected")
    return dict(wrong_targets=rejected, single_byte_offsets=corruptions)


def compiler(args, obj):
    check(obj["native"] == native(ROOT), "existing allocator projections")
    primary = list(obj["functions"].values()) + list(obj["wrappers"].values()) + list(obj["data"].values())
    alternate = []
    for label, group in obj["controls"].items():
        (alternate if label == "mallocx" else primary).extend(group.values())
    for entities, log, adapter in (
            (primary, "build.log", HERE/"adapter.rs"),
            (alternate, "negative.log", M/"RE-009-i3910-maps36/adapter.rs")):
        lines = (HERE/log).read_text(encoding="utf-8").splitlines()
        check(all(r["unit"]["sha256"]+"  "+r["unit"]["file"] in lines for r in entities),
              "emitted CGUs "+log)
        for path in (adapter, HERE/"sets.rs", HERE/"collect.sh"):
            check(any(s.startswith(sha(path.read_bytes())+"  ") and s.endswith("/"+path.name)
                      for s in lines), "compiler source "+path.name)
    check(bool(args.objects) == bool(args.negative), "supply both object directories")
    if args.objects:
        check(encode(extract(args.objects, args.negative, ROOT)) == encode(obj), "fresh compiler capture")
    print("PASS", "fresh" if args.objects else "saved", "ET_REL and source hashes", sha(encode(obj)))


def control_families(compiled):
    f = compiled["functions"]
    for role, k, wrapper in (("insert", 2, "50e800000000340159c3"), ("remove", 1, "e900000000")):
        w = compiled["wrappers"][role]
        check(w["raw"] == wrapper and w["fields"] == [[k, 4, -4, f[role]["symbols"][0]]],
              "typed Set wrapper polarity")
    result = {}
    for name, group in compiled["controls"].items():
        mismatches = []
        entries = {}
        for role, fn in group.items():
            r = f[role]
            same_shape = (raw(fn) == raw(r) and
                          [v[:3] for v in fn["fields"]] == [v[:3] for v in r["fields"]])
            same_frame = fn["unwind"] == r["unwind"]
            if not same_shape:
                mismatches.append(role)
            entries[role] = dict(length=len(raw(fn)), sha256=sha(raw(fn)), same_unlinked=same_shape,
                                 same_frame=same_frame)
        if name.startswith("path"):
            check(set(mismatches) == {"insert", "remove"} and len(raw(group["insert"])) == 240
                  and len(raw(group["remove"])) == 124, "PathBuf negative")
        elif name == "mallocx":
            check(mismatches == ["vacant"] and len(raw(group["vacant"])) == 250
                  and field(group["vacant"], 114) == "_rjem_mallocx" and
                  field(f["vacant"], 124) == "_rjem_malloc", "mallocx-only control")
        else:
            check(not mismatches and all(row["same_frame"] for row in entries.values()),
                  "String, Vec and ZST layout tie")
            for role, k, peer in (("insert", 323, "vacant"), ("remove", 258, "occupied")):
                check(field(group[role], k) in group[peer]["symbols"] and
                      field(group[role], 128) == "memcmp", "same concrete family")
        result[name] = entries
    return result


def helper_check(t, dis, obj, plan):
    # After the blind run, recheck the entire separate, already linked RE-002 peer records.
    # These operands are not inputs to the map prediction.
    result = {}
    rel = relocations(t)
    for role, packet in (("vacant", "btree-entry"), ("occupied", "btree-map-remove"),
                         ("recurse", "btree-data"), ("tracking", "btree-remove")):
        template = obj["functions"][role]
        a = int(plan["peers"][role]["start"], 16)
        folder = M/("RE-002-node115-"+packet+"-link")
        data = (folder/"linked-code.bin").read_bytes()
        comparison = (folder/"linked-comparison.json").read_bytes()
        ref = json.loads(comparison)
        check(ref["target_sha256"] == TARGET and sha(data) == ref["linked_sha256"], "existing peer")
        [entry] = [r for r in ref["records"] if r["id"] == f"node115-w3-thinlto-rust-alloc-{a:x}"]
        i, n = entry["offset"], entry["length"]
        body = data[i:i+n]
        check(sha(body) == entry["sha256"] and entry["dependency"] == "rust-alloc" and
              body == t.body(a, n) and a+n == t.fdes[a]["end"] and
              sha(raw(template)) == entry["source_sha256"] and
              [f[:3] for f in template["fields"]] == [f[:3] for f in entry["fields"]],
              role+" complete link")
        unlinked, exprs, observed, payloads = bytearray(body), [], {}, []
        for k, kind, add, name in template["fields"]:
            dest = a+k-add+unpack_from("<i", body, k)[0]
            check(observed.setdefault(name, dest) == dest, "peer symbol consistency")
            if name in plan["imports"]:
                check(hex(dest) == plan["imports"][name]["slot"], name)
            if name in obj["data"]:
                data_row = obj["data"][name]
                b = raw(data_row)
                if "filename" in data_row:
                    line, col = unpack_from("<II", b, 16)
                    payloads.append(location(t, rel, dest, data_row["filename"].encode(), line, col))
                else:
                    rodata(t, dest, b)
                    payloads.append(dict(address=hex(dest), bytes=b.hex(), length=len(b)))
            unlinked[k:k+4] = bytes(4)
            exprs.append(dict(offset=k, destination=hex(dest)))
        check(bytes(unlinked) == raw(template), "entire peer outside existing bindings")
        ops = operands(dis, a, body, exprs)
        detail = frame_evidence(t, a, template)
        result[role] = dict(id=entry["id"], start=hex(a), length=n, link=str(folder),
                            prior_evidence_sha256=sha(comparison), prior_offset=i, sha256=sha(body),
                            unwind=detail, instructions=ops, payloads=payloads)
    check(sum(len(row["instructions"]) for row in result.values()) == 62, "all helper operands")
    check(sum(len(row["payloads"]) for row in result.values()) >= 5, "literals and Locations")
    return result


def evaluate(compiled, bodies, plan, prior):
    t = u.load_target()
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    records, blob = [], b""
    for (key, a), entry, previous, field_at in zip(START.items(), prior, (732, 733), (323, 258), strict=True):
        old, n = entry["row"], LENGTH[key]
        fn = compiled["functions"][key]
        check(old["start"] == a and t.fdes[a]["end"] == a+n and n == len(raw(fn)), "entire root")
        check(old["relocations"]["pointer"] == ["records", previous, "relocations"] and
              old["component"] == "foundation" and old["dependency"] == "rust-alloc",
              "unchanged owner and prior")
        actual = t.body(a, n)
        result = compare(bodies[key], actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "unmasked comparison")
        insns = operands(d, a, actual, plan["root_relocations"][key])
        chain = history(old, actual, fn)
        check([v["offset"] for v in chain[0]["fields"]] == [field_at], "one prior mask")
        detail = frame_evidence(t, a, fn)
        check(detail["lsda"] is None and detail["comparison"]["personality"] is None, "plain FDE")
        neg = reject_alternatives(actual, plan, key)
        records.append(dict(id=old["id"], role=key, start=hex(a), end=hex(a+n), length=n,
                            source_offset=len(blob), source_body_sha256=sha(bodies[key]),
                            target_body_sha256=sha(actual), comparison=result, relocations=[],
                            instructions=insns, previous=chain, unwind=detail, controls=neg))
        blob += bodies[key]
        print("PASS", hex(a), key, n, sha(actual), "fields", len(insns),
              "FDE", detail["fde"], "LSDA", detail["lsda"], "prior masks",
              len(chain[0]["fields"]), "prior raw", chain[0]["result"]["raw_equal_bytes"])
    total = sum(len(r["instructions"]) for r in records)
    negatives = sum(len(r["controls"]["wrong_targets"]) for r in records)
    check((len(blob), total, negatives) == (673, 6, 6), "complete coverage")
    helpers = helper_check(t, d, compiled, plan)
    evidence = callers(t, d, START)
    controls = control_families(compiled)
    print("PASS 673/673 raw, no masks. 6 rejected target substitutions and 8 corruptions")
    print("PASS prior helper links 348+224+2754+653 bytes, 62 operands, 4 exact frames, no new credit")
    print("PASS", len(evidence["instructions"]), "caller instructions,", len(evidence["reaching"]),
          "uses with one register producer each, 4 tree operations,",
          len(evidence["exceptions"]), "cleanup landings and 3 diagnostics")
    print("PASS String/Vec and SetValZST/unit ties, PathBuf and mallocx-only controls")
    print("LIMIT key type ambiguity, external memcmp and allocator behavior, no execution or process link")
    return blob, dict(node115_sha256=TARGET, compiler_sha256=sha(encode(compiled)),
                      predictions_sha256=sha(encode(plan)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                      placed_sha256=sha(blob), records=records, controls=controls, prior_helpers=helpers,
                      callers=evidence)



def propose(path, prior, result):
    windows, shards = [], {}
    for rec, entry in zip(result["records"], prior, strict=True):
        old, shard = entry["row"], entry["shard"]
        data = (ROOT / shard).read_bytes()
        shards[shard] = sha(data)
        [live] = [r for r in json.loads(data)["windows"] if r["id"] == rec["id"]]
        check(old == live, "only propose against original prior")
        row = {k: live[k] for k in ("id", "label", "component", "target", "start",
                                   "end", "target_body_sha256", "dependency")}
        row.update(source=dict(path=PACKET+"placed.bin", encoding="binary",
                               offset=rec["source_offset"], length=rec["length"],
                               body_sha256=rec["source_body_sha256"]),
                   source_kind="Rust 1.95.0 ThinLTO BTreeMap operations linked via disjoint compiler sections and the named memcmp import",
                   boundary_basis="Complete STT_FUNC and node #115 FDE. Both bodies hidden together for operand prediction with independent unwind and unmasked raw comparison.",
                   evidence=PACKET+"comparison.json", prior_candidate=live)
        windows.append(row)
    digests = {PACKET+"comparison.json": sha(encode(result)),
               PACKET+"placed.bin": result["placed_sha256"]}
    payload = dict(prior_shard_sha256=shards, windows=windows, data_windows=[], evidence_sha256=digests)
    path.write_text(json.dumps(payload, indent=2)+"\n", encoding="utf-8")
    print("PASS preserved candidates and ownership", len(windows), sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, help="retained positive ET_REL units")
    parser.add_argument("--negative", type=Path, help="retained mallocx-only ET_REL units")
    parser.add_argument("--export", type=Path, help="write recomputed evidence to an existing directory")
    parser.add_argument("--propose", type=Path, help="emit a sidecar before registration")
    args = parser.parse_args()
    print("node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = json.loads((HERE / "compiler.json").read_bytes())
    compiler(args, obj)
    bodies, plan = predict(obj, 0)
    gc.collect()
    check((bodies, plan) == predict(obj, 0xcc), "redaction invariance")
    gc.collect()
    checked_artifact("predictions.json", encode(plan), args.export)
    # Only now compare against the original ELF and historical links.
    prior = json.loads((HERE / "prior.json").read_text(encoding="utf-8"))
    blob, result = evaluate(obj, bodies, plan, prior)
    checked_artifact("comparison.json", encode(result), args.export)
    checked_artifact("placed.bin", blob, args.export)
    if args.propose:
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
