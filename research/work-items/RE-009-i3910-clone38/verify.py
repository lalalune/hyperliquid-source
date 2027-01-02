"""Recompute the three checkpoint BTreeSet clone windows against static Linux node #115."""
import argparse
import gc
import json
from pathlib import Path
import sys

import capstone as cs

HERE, ROOT = Path(__file__).resolve().parent, Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from byte_progress import compare
from capture import M, check, encode, extract, field, frame, raw, sha, sources
from predict import Search, link

PACKET = "research/work-items/RE-009-i3910-clone38/"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = {"lower_selector": 0x245ff70, "scan": 0x391def0, "upper_selector": 0x5223620}
LENGTH = {key: 1205 for key in START}
THIRD = "upper_selector"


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
        fields = json.loads((ROOT / ref["path"]).read_text())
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
    check(actual == expected and delta == 0, "complete CFA and normalized frame")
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


def compiler(obj, objects):
    check(sources() == obj["sources"], "independent caller and support sources")
    log = (HERE/"build.log").read_text().splitlines()
    for p in (HERE/"clone.rs", HERE/"collect.sh", M/"RE-009-i3910-treemap37/adapter.rs"):
        check(any(s.startswith(sha(p.read_bytes())+"  ") and s.endswith("/"+p.name) for s in log),
              "compiler input "+str(p))
    for v in list(obj["functions"].values()) + list(obj["data"].values()):
        check(v["unit"]["sha256"]+"  "+v["unit"]["file"] in log, "emitted unit")
    if objects:
        check(encode(extract(objects)) == encode(obj), "fresh ET_REL extraction")
    f = obj["functions"]
    fn, drop = f["clone"], f["drop"]
    check(len(raw(fn)) == 1205 and len(fn["fields"]) == 34 and
          field(f["wrapper"], 27) in fn["symbols"] and
          field(fn, 53) == field(fn, 312) == fn["symbols"][0] and
          field(fn, 1148) == field(fn, 1187) in drop["symbols"] and
          field(drop, 98) == field(drop, 135) in f["dying"]["symbols"] and
          field(drop, 122) == "_rjem_sdallocx", "compiler edge constraints")
    check(len(drop["symbols"]) == len(f["dying"]["symbols"]) == 6, "alias groups")
    check(obj["sources"]["callers"]["scan"]["clone_sha256"] == sha(raw(fn)) and
          obj["sources"]["callers"]["inline"]["clone_size"] == 1196, "different inline probe")
    for base, alt in (("clone", "other"), ("drop", "drop_wrapper")):
        left, right = f[base], f[alt]
        check(raw(left) == raw(right) and [r[:3] for r in left["fields"]] ==
              [r[:3] for r in right["fields"]] and left["unwind"] == right["unwind"],
              "layout ambiguity retained")
    check(len(f["other"]["symbols"]) == 2 and any("7PathBuf" in s for s in f["other"]["symbols"])
          and len(raw(f["integer"])) == 773, "type controls")
    print("PASS", "fresh" if objects else "saved", "compiler capture", sha(encode(obj)))


def guards(t, dis, key, plan):
    # The outer call unwinds through a different path from the partially built clone.
    scan = plan["scanners"][key]
    a, n = int(scan["start"], 16), scan["length"]
    off = scan["offsets"]["clone"][0]-1
    outer = scan["offsets"]["drop_map"][0]-1
    seq = {i.address-a: i for i in dis.disasm(t.body(a, n), a)}
    [site] = [v for v in t.frame(a)["sites"] if v[0] <= off < v[0]+v[1]]
    pad = site[2]
    check(site[3] == 0 and pad == outer-11 and seq[pad].mnemonic == "mov"
          and seq[pad].op_str == "rbx, rax" and seq[pad+3].mnemonic == "lea"
          and seq[pad+3].op_str == "rdi, [rsp + 0xa8]" and
          seq[outer].operands[0].imm == int(scan["targets"]["drop_map"], 16), "outer landing")
    prefix = ([(359, "mov", "rdx, qword ptr [rsp + 0xb0]"), (367, "lea", "rdi, [rsp + 0x20]")]
              if key == "scan" else
              [(212, "mov", "rdx, qword ptr [rsp + 0xb0]"), (220, "lea", "rdi, [rsp + 0x18]"),
               (225, "mov", "rsi, r15")])
    check(all((seq[k].mnemonic, seq[k].op_str) == (op, args) for k, op, args in prefix), "height/result")
    actual = START[key]
    body = t.frame(actual)
    check(len(body["sites"]) == 14 and body["filters"] == {1: (-1,)}, "clone exception actions")
    [inner] = [v for v in body["sites"] if v[0] <= 1147 < v[0]+v[1]]
    check(inner == (1142, 49, 1199, 1) and inner[0] <= 1186 < inner[0]+inner[1], "double failure")
    child = {i.address-actual: i for i in dis.disasm(t.body(actual, 1205), actual)}
    check(all(child[k].mnemonic == "lea" and child[k].op_str == "rdi, [rsp + 8]"
              for k in (1142, 1181)) and child[1199].mnemonic == "call", "partial cleanup")
    return dict(outer_start=hex(a), outer_call=hex(a+off), outer_site=site, outer_landing=hex(a+pad),
                outer_drop_call=hex(a+outer), outer_drop=scan["targets"]["drop_map"],
                inner_calls=[hex(actual+1147), hex(actual+1186)], inner_site=inner,
                inner_landing=hex(actual+1199), inner_drop=plan["records"][key]["drop"],
                original_slot="rsp+0xa8", partial_slot="rsp+8", clone_sites=body["sites"])


def check_helpers(t, obj, plan):
    # Validate the pre-existing Wave 20 source separately. Fresh iterator code differs.
    older = M/"RE-002-node115-wave20-mono-link"
    record_file = (older/"linked-comparison.json").read_bytes()
    table = json.loads(record_file)
    code = (older/"linked-code.bin").read_bytes()
    check(table["target_sha256"] == TARGET and sha(code) == table["linked_sha256"], "Wave 20 pin")
    it = obj["functions"]["dying"]
    compiler = obj["functions"]["drop"]
    drop_sites = {}
    iterators = {}
    for key in START:
        a = int(plan["scanners"][key]["targets"]["dying"], 16)
        [r] = [r for r in table["records"] if r["id"] == f"node115-w20-sysroot-mono-{a:x}"]
        pos, n = r["offset"], r["length"]
        body = code[pos:pos+n]
        check(t.fdes[a]["end"] == a+n and n == len(raw(it)) and body == t.body(a, n) and
              sha(body) == r["sha256"] and r["candidates"] == 1 and
              r["source_symbol"].find("dying_next") >= 0, "disjoint iterator")
        unlinked = bytearray(body)
        for offset, kind, add, symbol in r["fields"]:
            unlinked[offset:offset+4] = bytes(4)
        check(sha(unlinked) == r["source_sha256"] and
              [v[:3] for v in it["fields"][3:]] == [v[:3] for v in r["fields"][3:]] and
              [v[0] for v in it["fields"][:3]] == [394, 454, 856] and
              [v[0] for v in r["fields"][:3]] == [229, 298, 499], "different iterator geometry")
        negative = compare(raw(it), body, [dict(offset=p, kind=k, width=4, addend=delta)
                                          for p, k, delta, name in it["fields"]])
        diff = negative["non_relocation_difference_offsets"]
        check(len(diff) == 769 and frame(t.frame(a)) != it["unwind"], "retain iterator disagreement")
        iterators[key] = dict(start=hex(a), length=n, offset=pos, id=r["id"], sha256=sha(body),
                              prior_source_sha256=r["source_sha256"], fresh_sha256=sha(raw(it)),
                              prior_fields=r["fields"], fresh_fields=it["fields"],
                              fixed_bytes=negative["non_relocation_bytes"],
                              raw_equal_bytes=negative["raw_equal_bytes"],
                              differing_fixed_bytes=len(diff), differing_offsets_sha256=sha(encode(diff)),
                              frame_matches=False)
        for choice in plan["records"][key]["trials"]:
            address = int(choice["drop"], 16)
            bindings = {field(compiler, 98): a,
                        "_rjem_sdallocx": int(plan["imports"]["_rjem_sdallocx"]["slot"], 16)}
            placed, _ = link(compiler, address, bindings)
            check(placed == t.body(address, 196) and t.fdes[address]["end"] == address+196,
                  "unmasked destructor peer")
            drop_sites[choice["drop"]] = dict(sha256=sha(placed), iterator=hex(a),
                                               frame=frame_evidence(t, address, compiler))
    check(len(drop_sites) == 4, "all distinct viable helpers")
    return dict(drops=drop_sites, iterators=iterators, prior=str(older),
                linked_comparison_sha256=sha(record_file))


def controls(key, a, fn, plan, actual):
    record = plan["records"][key]
    bindings = {x["symbol"]: int(x["destination"], 16) for x in record["link"]}
    wrong = {}
    def reject(label, altered):
        bad, _ = link(fn, a, {**bindings, **altered})
        trial = compare(bad, actual, [])
        check(not trial["raw_equal"], "wrong binding "+label)
        wrong[label] = dict(sha256=sha(bad), changes=trial["raw_difference_offsets"])
    reject("shift_recursion", {field(fn, 53): a+1})
    reject("wrong_allocator", {field(fn, 83): bindings["_rjem_sdallocx"]})
    for other in sorted(set(START)-{key}):
        alternative = plan["records"][other]
        reject("other_drop_"+other, {field(fn, 1148): int(alternative["drop"], 16)})
        reject("other_data_"+other, {v["symbol"]: int(v["destination"], 16)
                                     for v in alternative["link"] if v["kind"] == 2})
    if key == THIRD:
        alternate = plan["scanners"][key]["targets"]["drop_map"]
        reject("scanner_cleanup", {field(fn, 1148): int(alternate, 16)})
        [other] = [v for v in record["trials"] if v["drop"] == alternate]
        check(wrong["scanner_cleanup"]["sha256"] == other["sha256"], "competing trial")
    corruptions = [0]+[r[0] for r in fn["fields"]]
    for i in corruptions:
        bad = bytearray(actual)
        bad[i] ^= 1
        failure = compare(bad, actual, [])
        check(not failure["relocation_qualified"] and failure["raw_difference_offsets"] == [i],
              "nonmatching byte escaped detection")
    return dict(failed_alternatives=wrong, failed_single_bit_offsets=corruptions)


def partial_candidate(fn, plan):
    # Build the conservative alternative without either disputed displacement.
    fields, masks = [], []
    for v in fn["fields"]:
        k, kind, add, sym = v
        if k in (1148, 1187):
            masks.append(dict(offset=k, kind=kind, width=4, addend=add))
        else:
            fields.append(v)
    check(len(masks) == 2 and len(fields) == 32, "kept masks")
    bindings = {r["symbol"]: int(r["destination"], 16)
                for r in plan["records"][THIRD]["link"] if r["offset"] not in (1148, 1187)}
    linked, _ = link(dict(fn, fields=fields), START[THIRD], bindings)
    return linked, masks


def evaluate(obj, bodies, plan, prior, partial, masks):
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    t = u.load_target()
    records = []
    fn = obj["functions"]["clone"]
    assets = {"placed.bin": b"", "conditional.bin": b"", "masked.bin": partial}
    for (key, a), e, previous in zip(START.items(), prior, (320, 370, 406), strict=True):
        old, n = e["row"], LENGTH[key]
        check(old["component"] == "foundation" and old["dependency"] == "rust-alloc" and
              old["relocations"]["pointer"] == ["records", previous, "relocations"] and
              a == old["start"] and t.fdes[a]["end"] == a+n, "scope and full FDE")
        actual = t.body(a, n)
        prediction = plan["records"][key]
        result = compare(bodies[key], actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "complete unmasked bytes")
        chain = history(old, actual, fn)
        check([len(r["fields"]) for r in chain] == [10, 12, 34], "previous masks")
        instructions = operands(d, a, actual, prediction["link"])
        metadata = frame_evidence(t, a, fn)
        check(metadata["cfa_padding_delta"] == 0, "exact CFA including padding")
        extent = t._offset(".gcc_except_table", t.frame(a)["lsda_va"])
        table = raw(obj["exception"])
        check(len(table) == 92 and table == t.data[extent:extent+92], "full LSDA including tail")
        metadata["whole_lsda_sha256"] = sha(table)
        metadata["parsed_lsda_length"] = len(t.frame(a)["lsda"])
        role = "conditional.bin" if key == THIRD else "placed.bin"
        record = dict(id=old["id"], name=key, start=hex(a), length=n, end=hex(a+n),
                      rule=prediction["rule"], artifact=role, source_offset=len(assets[role]),
                      source_body_sha256=sha(bodies[key]), target_body_sha256=sha(actual),
                      comparison=result, relocations=[], instructions=instructions, previous=chain,
                      controls=controls(key, a, fn, plan, actual), unwind=metadata,
                      cleanup=guards(t, d, key, plan))
        records.append(record)
        assets[role] += bodies[key]
        print("PASS", hex(a), prediction["rule"], sha(actual), "prior raw",
              chain[0]["result"]["raw_equal_bytes"], "current", n, "fields", len(instructions),
              "FDE", metadata["fde"], "LSDA", metadata["lsda"])
    actual = t.body(START[THIRD], LENGTH[THIRD])
    partial_result = compare(partial, actual, masks)
    check(partial_result["relocation_qualified"] and not partial_result["raw_equal"]
          and partial_result["relocation_bytes"] == 8 and
          masks == records[-1]["previous"][0]["fields"][-2:], "conservative alternative")
    masked = dict(records[-1], rule="keep_two_cleanup_masks", artifact="masked.bin",
                  source_body_sha256=sha(partial), relocations=masks, comparison=partial_result,
                  instructions=[v for v in records[-1]["instructions"] if v["offset"] not in (1148, 1187)])
    # Reference the complete history once. Conditional controls have no bearing on the two masks.
    for name in ("previous", "cleanup", "controls"):
        del masked[name]
    peers = check_helpers(t, obj, plan)
    check(len(assets["placed.bin"]) == 2410 and len(assets["conditional.bin"]) == 1205 and
          sum(len(r["controls"]["failed_alternatives"]) for r in records) == 19,
          "positive and negative totals")
    print("PASS 2410/2410 in two scoped placements, plus conditional 1205/1205")
    print("PASS third independent subset", partial_result["raw_equal_bytes"], "/ 1205 raw",
          "two unresolved cleanup fields", partial_result["raw_difference_offsets"])
    print("PASS 256 complete disjoint siblings, 1 incomplete, 38 matched drops, 4 corroborated bodies")
    print("PASS 22 disjoint recursive cleanup controls, 6 decisive, 16 abstentions")
    print("PASS 19 substitutions and 105 single-bit controls rejected, 3 full 92-byte exception tables")
    print("LIMIT third cleanup pair assumes retained direct caller, fresh iterators differ at 769 fixed bytes")
    return assets, dict(target_sha256=TARGET, prior_sha256=sha((HERE/"prior.json").read_bytes()),
                        compiler_sha256=sha(encode(obj)), predictions_sha256=sha(encode(plan)),
                        records=records, masked=masked, helpers=peers,
                        asset_sha256={k: sha(v) for k, v in assets.items()})


def propose(folder, prior, result):
    cases = {"replacements": list(zip(prior[:2], result["records"][:2], strict=True)),
             "conditional": [(prior[-1], result["records"][-1])],
             "masked": [(prior[-1], result["masked"])]}
    qualification = {
        "replacements": "Unique destructor with the checkpoint scanner's iterator. No code masks.",
        "conditional": "Requires a retained direct user for each compatible destructor. "
                       "A second iterator-compatible drop exists. No code masks under this condition.",
        "masked": "Two compatible cleanup destinations remain. Both PLT32 fields stay masked."}
    for name, group in cases.items():
        hashes, windows = {}, []
        evidence = {PACKET+"comparison.json": sha(encode(result)),
                    PACKET+"predictions.json": result["predictions_sha256"]}
        for entry, rec in group:
            old, shard = entry["row"], entry["shard"]
            data = (ROOT/shard).read_bytes()
            hashes[shard] = sha(data)
            [live] = [r for r in json.loads(data)["windows"] if r["id"] == rec["id"]]
            check(old == live, "only propose against original prior")
            row = {k: live[k] for k in ("id", "label", "component", "target", "start",
                                        "end", "target_body_sha256", "dependency")}
            src = rec["artifact"]
            evidence[PACKET+src] = result["asset_sha256"][src]
            row.update(source=dict(path=PACKET+src, encoding="binary", length=rec["length"],
                                   offset=rec["source_offset"], body_sha256=rec["source_body_sha256"]),
                       source_kind="Rust 1.95.0 ThinLTO BTreeMap clone_subtree from a String set",
                       boundary_basis="Full STT_FUNC and node #115 FDE. Three functions hidden for "
                                      "placement from disjoint scanner and recursive sibling calls. "
                                      + qualification[name],
                       evidence=PACKET+"comparison.json", prior_candidate=live)
            if name == "masked":
                row["relocations"] = dict(path=PACKET+"comparison.json", pointer=["masked", "relocations"])
            windows.append(row)
        payload = dict(prior_shard_sha256=hashes, windows=windows, data_windows=[], evidence_sha256=evidence)
        path = folder/(name+".json")
        path.write_bytes((json.dumps(payload, indent=2)+"\n").encode())
        print("PASS", name, "sidecar", len(windows), sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--objects", type=Path, help="retained ET_REL directory")
    parser.add_argument("--export", type=Path, help="recompute artifacts in an existing folder")
    parser.add_argument("--propose", type=Path, help="write alternatives before integration")
    args = parser.parse_args()
    print("node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = json.loads((HERE/"compiler.json").read_bytes())
    compiler(obj, args.objects)
    bodies, plan = predict(obj, 0)
    gc.collect()
    check((bodies, plan) == predict(obj, 0xcc), "redaction invariance")
    gc.collect()
    partial, masks = partial_candidate(obj["functions"]["clone"], plan)
    checked_artifact("predictions.json", encode(plan), args.export)
    # Only after freezing all candidates use the original ELF and the past comparisons.
    prior = json.loads((HERE/"prior.json").read_bytes())
    assets, result = evaluate(obj, bodies, plan, prior, partial, masks)
    checked_artifact("comparison.json", encode(result), args.export)
    for name, data in assets.items():
        checked_artifact(name, data, args.export)
    if args.propose:
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
