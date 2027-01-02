"""RE-009 #3910. From repository root, check five direct callees, Linux x86-64 node #115."""
import argparse
import gc
import importlib.util
import json
from pathlib import Path
import sys

import capstone as cs

HERE, ROOT = Path(__file__).resolve().parent, Path.cwd()
sys.path[:0] = [str(HERE), "tools", "research/work-items/RE-009-i3910-maps36"]
import unwind_compare_115 as u
from byte_progress import compare
from capture import check, encode, raw, sha
from callers import decode_and_compare
from export import START, LENGTH, MAPS, corpus, load, project
from place import Graph
from frames import predict_frames, compare_frames

PACKET = "research/work-items/RE-009-i3910-iter37/"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
spec = importlib.util.spec_from_file_location("maps36_checks", MAPS / "verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def artifact(name, data, folder):
    if folder:
        (folder / name).write_bytes(data)
    else:
        check(data == (HERE / name).read_bytes(), "drift "+name)
    print("PASS", name, len(data), sha(data))


def compiler(args):
    obj = load(HERE / "compiler.json")
    check(bool(args.positive) == bool(args.trial), "provide both builds")
    if args.positive:
        check(encode(project(args.positive, args.trial)) == encode(obj), "ET_REL projection")
    for variant, control_keys in (("positive", ("other", "partial_row", "partial_slice", "partial_io")),
                                  ("trial", ("address", "bytes"))):
        rows = [obj["controls"][k] for k in control_keys]
        info = (HERE / (variant+".log")).read_text().splitlines()
        if variant == "positive":
            rows += list(obj["functions"].values())
            check(sha((HERE / "iter.rs").read_bytes())+"  iter.rs" in info, "probe hash")
        check(all(r["unit"]["sha256"]+"  "+r["unit"]["file"] in info for r in rows),
              "post-ThinLTO unit hashes")
        inputs = [r.split("  ") for r in info if "  " in r and "/" in r]
        check(len(inputs) == (9 if variant == "positive" else 8) and
              all(sha(Path(path).read_bytes()) == h for h, path in inputs), "pinned inputs")
    print("PASS", "recomputed" if args.positive else "saved", "ET_REL", sha(encode(obj)))
    return obj


def hidden(fill, src):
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
        # The loader has parsed the ELF. Remove the index entries and erase
        # each record before either peer search. No root frame is cached.
        f = elf.fdes.pop(a)
        at = elf._offset(".eh_frame", f["fde"])
        size = len(elf._record_bytes(f["fde"]))
        data[at:at+size] = bytes([fill])*size
        if f["lsda"] is not None:
            at = elf._offset(".gcc_except_table", f["lsda"])
            size = len(bytes.fromhex(src["functions"][key]["unwind"]["lsda"]))
            data[at:at+size] = bytes([fill])*size
        check(not any(b < a+n and r["end"] > a for b, r in elf.fdes.items()), "no overlapping FDE")
    elf.data = bytes(data)
    check(not elf._frames, "empty frame cache")
    return elf


def predict(src, fill):
    image = hidden(fill, src)
    bodies, plan = Graph(image, src).run()
    plan["frames"] = predict_frames(image, src)
    check(all(len(v) == LENGTH[k] for k, v in bodies.items()), "root lengths")
    print("PASS hidden", hex(fill), "plan", sha(encode(plan)))
    return bodies, plan


def history(entry, actual, fn):
    out = []
    start = entry["start"]
    compiled = {k: (kind, add) for k, kind, add, _ in fn["fields"]}
    while entry:
        check((entry["start"], entry["end"], entry["target_body_sha256"]) ==
              (start, start+len(actual), sha(actual)), "historical range")
        p, ref = entry["source"], entry["relocations"]
        data = Path(p["path"]).read_bytes()
        if p["encoding"] == "hex":
            data = bytes.fromhex(data.decode("ascii"))
        else:
            check(p["encoding"] == "binary", "source encoding")
        code = data[p["offset"]:p["offset"]+len(actual)]
        check(sha(code) == p["body_sha256"], "historical bytes")
        fields = load(Path(ref["path"]))
        for key in ref["pointer"]:
            fields = fields[key]
        changes = []
        for f in fields:
            k, kind = f["offset"], f.get("kind", f.get("type"))
            check(k in compiled and f.get("width", 4) == 4 and compiled[k][1] == f["addend"], "old field")
            if kind != compiled[k][0]:
                check(start == START["ring"] and k in (78, 94, 108) and
                      (kind, compiled[k][0]) == (2, 4), "historical PC32 vs PLT32")
                changes.append(k)
        result = compare(code, actual, fields)
        # Original same-extent candidates are known failures. Preserve the
        # non-relocation tag and element-stride differences as negative tests.
        failures = {(START["result"], 2): {2: [8, 2]},
                    (START["receipts"], 2): {41: [72, 40], 88: [72, 40]}}
        expected = failures.get((start, len(out)), {})
        observed = {i: [code[i], actual[i]] for i in result["non_relocation_difference_offsets"]}
        check(observed == expected and result["relocation_qualified"] == (not expected),
              "historical positives and negatives")
        out.append(dict(path=p["path"], sha256=sha(code), fields=fields, result=result,
                        unlinked_equal=code == raw(fn), pc32_now_plt32=changes, tag_or_stride=observed))
        entry = entry.get("prior_candidate")
    return out


def controls(obj, src):
    tests = {}
    for alt, role, length in (("address", "result", 66), ("bytes", "ring", 451), ("other", "receipts", 116)):
        a = raw(obj["controls"][alt])
        b = raw(obj["functions"][role])
        diff = [k for k, (x, y) in enumerate(zip(a, b)) if x != y]
        check(len(a) == length and a != b, "compiler negative")
        if alt != "bytes":
            check(diff == ([36, 37] if alt == "address" else [41, 88]), "equal-length variant")
        tests[alt] = dict(role=role, size=length, sha256=sha(a), differing_prefix=diff)
    for name in ("slice", "row", "io"):
        a = raw(obj["controls"]["partial_"+name])
        b = src["templates"][name]
        check(len(a) != b["size"], "retain limited peer "+name)
        tests[name] = dict(size=len(a), sha256=sha(a), full_size=b["size"], full_sha256=b["sha256"])
    return tests


def tables(elf, plan, dis):
    out = []
    for name in ("error_table", "result_table"):
        info = plan["metadata"][name]
        addr, base = int(info["base"], 16), int(info["origin"], 16)
        off = elf._offset(".rodata", addr)
        data = elf.data[off:off+28]
        n = elf.fdes[base]["end"]-base
        boundaries = {p-base for p, *_ in dis.disasm_lite(elf.body(base, n), base)}
        check(data == bytes.fromhex(info["raw"]) and set(info["label_offsets"]) <= boundaries,
              "raw table and destinations")
        wrong = []
        for k in range(0, 28, 4):
            bad = bytearray(data)
            bad[k] ^= 1
            r = compare(bad, data, [])
            check(not r["relocation_qualified"] and r["raw_difference_offsets"] == [k], "table negative")
            wrong.append(k)
        out.append(dict(role=name, mutated=wrong, sha256=sha(data)))
    return out


def evaluate(obj, src, bodies, plan, prior):
    elf = u.load_target()
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    edges = decode_and_compare(elf, d, plan, src, base.EDGES)
    records, blob = [], b""
    for key, entry in zip(START, prior, strict=True):
        old = entry["row"]
        a, n = START[key], LENGTH[key]
        check(old["start"] == a and elf.fdes[a]["end"] == a+n, "complete FDE")
        fn = src["functions"][key]
        actual = elf.body(a, n)
        result = compare(bodies[key], actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "zero masks")
        fields = base.operands(d, a, actual, plan["root_relocations"][key])
        chain = history(old, actual, fn)
        detail = base.frame_evidence(elf, a, fn)
        check(detail["comparison"] == fn["unwind"], "exact normalized unwind, including padding")
        detail["placement"] = compare_frames(elf, a, fn["unwind"], plan["frames"][key])
        check(detail["placement"]["unique_before_comparison"] == (key != "receipts"), "FDE ambiguity")
        neg = base.reject_alternatives(actual, plan, key)
        records.append(dict(id=old["id"], role=key, start=hex(a), end=hex(a+n), length=n,
                            source_offset=len(blob), source_body_sha256=sha(bodies[key]),
                            target_body_sha256=sha(actual), comparison=result, relocations=[],
                            instructions=fields, previous=chain, unwind=detail, controls=neg))
        blob += bodies[key]
        print("PASS", hex(a), key, n, sha(actual), "fields", len(fields),
              "FDE", detail["fde"], "LSDA", detail["lsda"], "prior masks",
              len(chain[0]["fields"]), "prior raw", chain[0]["result"]["raw_equal_bytes"])
    total = sum(len(r["instructions"]) for r in records)
    negatives = sum(len(r["controls"]["wrong_targets"]) for r in records)
    masks = sum(len(r["previous"][0]["fields"]) for r in records)
    before = sum(r["previous"][0]["result"]["raw_equal_bytes"] for r in records)
    check((len(blob), total, negatives, before, masks) == (698, 30, 146, 632, 22), "all totals")
    other = controls(obj, src)
    table = tables(elf, plan, d)
    print("PASS 13 Storage calls, 30 fields, 698/698 raw, no masks. Previous 632/698 and 22 masked fields")
    print("PASS 5 normalized FDEs and 4 raw LSDAs. Two distinct seven-case jump tables")
    print("PASS 4 unique raw FDEs. The receipt FDE picks one of 3 identical adjacent LSDAs")
    print("PASS 146 wrong links, 35 code mutations, 14 table mutations and 3 alternate compiler bodies rejected")
    print("LIMIT compiler-layout evidence. Three partial leaf controls and short Display differ from full peers")
    return blob, dict(node115_sha256=TARGET, compiler_sha256=sha(encode(obj)),
                      predictions_sha256=sha(encode(plan)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                      placed_sha256=sha(blob), records=records, storage_references=edges,
                      compiler_controls=other, switch_controls=table)


def propose(path, prior, result):
    windows, shards = [], {}
    for rec, entry in zip(result["records"], prior, strict=True):
        old, shard = entry["row"], entry["shard"]
        data = Path(shard).read_bytes()
        shards[shard] = sha(data)
        [live] = [r for r in json.loads(data)["windows"] if r["id"] == rec["id"]]
        check(old == live, "only propose against original prior")
        row = {k: live[k] for k in ("id", "label", "component", "target", "start",
                                   "end", "target_body_sha256", "dependency")}
        row.update(source=dict(path=PACKET+"placed.bin", encoding="binary",
                               offset=rec["source_offset"], length=rec["length"],
                               body_sha256=rec["source_body_sha256"]),
                   source_kind="Rust 1.95.0 ThinLTO archive and request helpers linked from disjoint compiler users",
                   boundary_basis="Full STT_FUNC and node #115 FDE. Five bodies hidden together for signed-field prediction, with independent unwind and unmasked raw comparison.",
                   evidence=PACKET+"comparison.json", prior_candidate=live)
        windows.append(row)
    digests = {PACKET+"comparison.json": sha(encode(result)), PACKET+"placed.bin": result["placed_sha256"]}
    payload = dict(prior_shard_sha256=shards, windows=windows, data_windows=[], evidence_sha256=digests)
    path.write_text(json.dumps(payload, indent=2)+"\n")
    print("PASS preserved candidates and ownership", len(windows), sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--positive", type=Path, help="final probe object directory")
    parser.add_argument("--trial", type=Path, help="control object directory")
    parser.add_argument("--export", type=Path, help="write recomputed evidence to this existing directory")
    parser.add_argument("--propose", type=Path, help="emit replacements before registration")
    args = parser.parse_args()
    print("Linux node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = compiler(args)
    src = corpus(obj)
    bodies, plan = predict(src, 0)
    gc.collect()
    check((bodies, plan) == predict(src, 0xcc), "redaction invariance")
    gc.collect()
    artifact("predictions.json", encode(plan), args.export)
    # No earlier root operands, prior scores or hashes were needed for prediction.
    prior = load(HERE / "prior.json")
    blob, result = evaluate(obj, src, bodies, plan, prior)
    artifact("comparison.json", encode(result), args.export)
    artifact("placed.bin", blob, args.export)
    if args.propose:
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
