"""Relink compiler bodies for Tokio task destruction and paired task binding in node #115."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = "f675fbcda6cbadb1e9be5dd024e6d79175cb7189e8df359bb9d87f93352e8165"


PINS = {
    "RE-001-node115-wave20-unattributed-a-census/bodies.bin":
        "db9ebd7711abad9c7a9fed562fdd2d6c6c1da21f1216b539ea5dffdeec4a1d97",
    "RE-001-node115-wave20-unattributed-a-census/windows.json":
        "619b4d31f347dcf1c2eec7cf4cfd1478f7367eadd3825bac584ff05c97a91dd0",
    "RE-002-node115-concrete-crates-wave17-census/bodies.bin":
        "ccaeea5160e84c1523a59aef7c8f655d1e40a549b8690da4193f4c4884fb540c",
    "RE-002-node115-concrete-crates-wave17-census/census.json":
        "09ce1577216faf973340848ff1969ed80f149d708b9d63e7ed58b7f9888189a9",
    "RE-002-node115-rust-vendor-wave5-census/bodies.bin":
        "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    "RE-002-node115-rust-vendor-wave5-census/census.json":
        "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
    "RE-002-node115-wave20-vendored-deps-census/bodies.bin":
        "e4d4dc2bc70dd47cc01283f32ac684519a072aa4beafbde343725d65b01dda0e",
    "RE-002-node115-wave20-vendored-deps-census/windows.json":
        "9d547a0cecce39ab862f714ae5c1b4f3a8974c3b7f6fa48206091e9c6fc6540f",
    "RE-002-node115-zforks-wave3-byte-matches/bodies.bin":
        "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    "RE-002-node115-zforks-wave3-byte-matches/records.json":
        "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
}

# A single registered address identifies each source cohort by digest.
SEEDS = (0x146c650, 0x146f2a0, 0x146fa10, 0x146fe00, 0x15e3550, 0x15e3c40,
         0x15e4560, 0x15e4830, 0x15f15a0, 0x15f2590, 0x15f6f80, 0x16005e0,
         0x16dc370, 0x2aae520, 0x2ab7580, 0x2ab7860, 0x2ac3550)
EXTRA = {0x2ab7860: (0x3d0c0b0, 0x5a40120)}
SCHEDULER = "a2a823408e94775c49d0fbbb20fb71c82db4d4c8db6f3914fa95c0e444460736"
ABORT = "cbb6f2ec632095273201ce2875f24d192a1cdbe25c04425db63802c8625c284d"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def source(row, files):
    src = row["source"]
    rel = row["relocations"]
    doc = files[rel["path"]]
    for key in rel["pointer"][:-1]:
        doc = doc[key]
    raw = files[src["path"]][src["offset"]:src["offset"]+row["end"]-row["start"]]
    require(rel["pointer"][-1] == "relocations" and doc["source_body_sha256"] == digest(raw)
            and digest(raw) == src["body_sha256"] and src["encoding"] == "binary", "census input")
    sym = doc["source_symbol"] if "source_symbol" in doc else doc["symbol"]
    fields = []
    for f in doc["relocations"]:
        p, k = f["offset"], f.get("kind", f.get("type"))
        require(k in (2, 4, 9) and (f["width"], f["addend"]) == (4, -4)
                and raw[p:p+4] == bytes(4), "compiler relocation")
        fields.append((p, k, f["addend"]))
    return raw, fields, sym


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def anchors(elf, frames, read, rows):
    scheduler = HERE.parent/"RE-002-node115-tokio-scheduler-link/linked-comparison.json"
    abort = HERE.parent/"RE-002-node115-tokio-abort-link/linked-comparison.json"
    earlier = json.loads(checked(scheduler, SCHEDULER))
    tasks = json.loads(checked(abort, ABORT))
    registered = {r["start"]: r for r in earlier["records"]}
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    callers, choices = [], []
    for va in (0x5ce1f50, 0x5cf78f0):
        r = registered[va]
        code = read(va)
        require(digest(code) == r["sha256"], "scheduler caller")
        refs = []
        for p, k, s, d, a in r["builds"][0]["fields"]:
            if "alloc4sync16Arc" in s and "9drop_slow" in s:
                require(k == 9 and a == -4 and pc(code, va, p) == d, "Arc slot")
                refs.append([p, d])
        callers.append([va, digest(code), refs])
        choices.append({d for p, d in refs})
    slots = sorted(set.intersection(*choices))
    require(len(slots) == 2, "shared Arc slots")
    helpers = []
    for s in slots:
        v = rel[s]
        r = registered[v]
        require(digest(read(v)) == r["sha256"] and "9drop_slow" in r["builds"][0]["symbol"], "Arc helper")
        helpers.append([s, v, r["sha256"]])

    # For the interleaved dealloc family, order by the independent task
    # drop functions reached from the corresponding abort callbacks.
    history = {r["start"]: r for r in tasks["records"]}
    lineage = []
    for w in tasks["predictions"]:
        methods = [rel[w["vtable"]+8*i] for i in range(7)]
        require(methods == w["methods"] and all(v in frames for v in methods), "callbacks")
        va, ab = methods[2], methods[5]
        if va not in rows or rows[va]["source"]["body_sha256"] != rows[0x15e3550]["source"]["body_sha256"]:
            continue
        callback = read(ab)
        drop = pc(callback, ab, 22)
        require(digest(callback) == history[ab]["sha256"] and callback[20:22].hex() == "0f84" and
                drop == w["predicted"] and drop in rows and va != drop, "abort witness")
        lineage.append([va, w["vtable"], ab, drop])
    require(len(lineage) == 4 and len({d for _, _, _, d in lineage}) == 4, "dealloc order")
    return dict(callers=callers, helpers=helpers, lineage=sorted(lineage))


def predict(va, group, seed, proof, refs, read):
    pool = {s for s, _, _ in proof["helpers"]}
    key = None
    if seed == 0x2ab7860:
        peers = group-{va}
    else:
        order = sorted(group)
        if seed == 0x15e3550:
            drops = {v: d for v, _, _, d in proof["lineage"]}
            require(set(order) == set(drops), "deallocation family")
            order.sort(key=drops.get)
        require(len(order) % 2 == 0, "paired bodies")
        peers = {order[order.index(va) ^ 1]}
        if seed != 0x16005e0:
            key, = [p for p, k, _ in refs if k == 9 and p in (23, 27)]
    require(peers and va not in peers, "held-out method")
    fields = []
    alternatives = []
    for p, k, add in refs:
        dst, = {pc(read(v), v, p) for v in peers}
        if key == p:
            require(dst in pool, "paired Arc slot")
            alternatives.append(dst)
            dst, = pool-{dst}
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, peers=sorted(peers), key=key, alternatives=alternatives)


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def rebuild(args):
    node = ROOT/"artifacts/node/115/hl-node"
    data = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(data))
    text, eh = [elf.get_section_by_name(n) for n in (".text", ".eh_frame")]
    base = text["sh_addr"]-text["sh_offset"]
    frames = {}
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            found = pattern.search(line)
            if not found:
                continue
            offset, a, b = (int(x, 16) for x in found.groups())
            if text["sh_addr"] <= a < b <= text["sh_addr"]+text["sh_size"]:
                require(a not in frames, "duplicate FDE")
                frames[a] = b, eh["sh_offset"]+offset
        require(child.wait() == 0, "readelf")

    def read(addr):
        return data[addr-base:frames[addr][0]-base]

    files = {}
    for path, sha in PINS.items():
        name = "research/work-items/"+path
        body = checked(args.input_root/name, sha)
        files[name] = json.loads(body) if path.endswith(".json") else body
    ledger = json.loads(checked(args.input_root/"research/byte-windows.json", REGISTRY))
    rows = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    proof = anchors(elf, frames, read, rows)
    jobs = {}
    for seed in SEEDS:
        ref = rows[seed]
        h = ref["source"]["body_sha256"]
        known = {v for v, r in rows.items() if r["source"]["body_sha256"] == h}
        group = known | set(EXTRA.get(seed, ()))
        raw, refs, _ = source(ref, files)
        require(len(group) >= 2 and not group.intersection(jobs), "source cohort")
        for v in group:
            end = frames[v][0]
            require(end-v == len(raw) and all(v == u or end <= u or frames[u][0] <= v for u in group), "FDE")
            if v in known:
                row = rows[v]
                require(row["end"] == end and source(row, files)[:2] == (raw, refs), "matching census")
            else:
                require(all(v >= r["end"] or end <= r["start"] for r in rows.values()), "overlap")
                row = ref
            jobs[v] = row, group, seed
    require(len(jobs) == 61 and len(set(jobs)-set(rows)) == 2, "cohorts")
    address_trials = []
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, group, seed) in sorted(jobs.items()):
        raw, refs, name = source(row, files)
        fields, witness = predict(va, group, seed, proof, refs, read)
        witness["seed"] = seed
        predictions.append(witness)
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        if va in rows:
            require(digest(image) == row["target_body_sha256"], "target digest")
        controls = []
        for i, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        for other in witness["alternatives"]:
            trial = [r.copy() for r in fields]
            j, = [j for j, field in enumerate(fields) if field[0] == witness["key"]]
            trial[j][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "other destination")
            alternatives.append([va, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        if seed == 0x15e3550:
            # Retain the unsuccessful direct address ordering on this cohort.
            simple = sorted(group)
            other = simple[simple.index(va) ^ 1]
            trial = []
            for p, k, sym, d, add in fields:
                dest = d if p == witness["key"] else pc(read(other), other, p)
                trial.append([p, k, sym, dest, add])
            wrong = apply(raw, va, trial)
            require(wrong != target, "naive peer")
            address_trials.append([va, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(source=row["source"], relocations=row["relocations"], symbol=name, fields=fields,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component=row["component"],
                    dependency=row["dependency"], builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        if va in rows:
            info.update(id=row["id"], status="upgrade", prior_sha256=digest(raw))
        else:
            info.update(id=f"node115-tokio-cell-{va:x}", status="new")
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=PINS, proof=proof,
                  address_trials=address_trials, scheduler_sha256=SCHEDULER, abort_sha256=ABORT,
                  records=records, predictions=predictions, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
