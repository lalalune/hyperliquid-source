"""Relink compiler bodies for repeated Tokio helpers and scheduler calls in node #115."""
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
    "RE-002-node115-rust-tls-runtime-census/bodies.bin":
        "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    "RE-002-node115-rust-tls-runtime-census/census.json":
        "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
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
SEEDS = (0x1471d30, 0x150d9f0, 0x15a9ba0, 0x15de2e0, 0x15de690,
         0x15defd0, 0x15dff30, 0x15e5ed0, 0x15e6140, 0x15ef510,
         0x161a430, 0x16e3040, 0x172cd60, 0x26e3130, 0x29e0f20,
         0x29f5390, 0x2a95b70, 0x2a95e70, 0x2abb5c0, 0x2de59d0, 0x2e2fa40)
EXTRA = {0x1471d30: (0x3d0eb00, 0x5a4fee0), 0x16e3040: (0x5aa6f70,),
         0x29e0f20: (0x4783760, 0x4783880), 0x2a95b70: (0x5a3ca90,),
         0x2a95e70: (0x5a3cd30,), 0x2abb5c0: (0x5a513b0,)}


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


def families(frames, read, rows):
    # Closed groups between disjoint FDE boundaries. Validate cardinality,
    # contiguity and the registered members of each callee family.
    out = []
    for start, end, key, lo, hi, role, total, identified, siblings in (
        (0x15e6140, 0x15e7460, 56, 0x15fc070, 0x15fd8b0, "Cell$LT$T$C$S$GT$3new", 17, 14,
         [(0x15e6260, 59)]),
        (0x16e3040, 0x16e37c0, 41, 0x16e84a0, 0x16e9220, "OwnedTasks$LT$S$GT$4bind", 8, 7, []),
        (0x5aa6ca0, 0x5aa7240, 41, 0x5964d40, 0x59660c0, "OwnedTasks$LT$S$GT$4bind", 12, 8,
         [(x, 48) for x in range(0x5aa7240, 0x5aa7780, 0xe0)]),
    ):
        pool = sorted(v for v in frames if lo <= v < hi)
        require(len(pool) == total and pool[0] == lo and hi in frames, "callee boundaries")
        require(all((frames[v][0]+15) & ~15 == b for v, b in zip(pool, [*pool[1:], hi])), "alignment")
        named = [v for v in pool if v in rows]
        require(len(named) == identified and all(role in rows[v]["label"] for v in named), "callee family")
        other = []
        for v, p in siblings:
            code = read(v)
            dst = v+p+4+struct.unpack_from("<i", code, p)[0]
            require(code[p-1] == 0xe8 and dst in pool, "other direct call")
            other.append([v, p, dst, digest(code)])
        out.append(dict(start=start, end=end, key=key, pool=pool, census=named, other=other))
    return out


def predict(va, group, families, refs, read):
    family = [r for r in families if r["start"] <= va < r["end"]]
    peers = group-{va}
    key = None
    other = []
    if family:
        f, = family
        key = f["key"]
        peers = {v for v in peers if f["start"] <= v < f["end"]}
        other = [d for v, p, d, h in f["other"]]
        require(va not in [v for v, *_ in f["other"]], "separate caller")
    require(peers and all(v+len(read(v)) <= va or va < v for v in peers), "held-out method")
    fields = []
    alternatives = []
    for p, k, add in refs:
        choices = {v+p-add+struct.unpack_from("<i", read(v), p)[0] for v in peers}
        if key == p:
            pool = set(f["pool"])
            used = choices | set(other)
            require(k == 4 and used < pool and len(used) == len(peers)+len(other), "distinct destinations")
            dst, = pool-used
            alternatives = sorted(used)
        else:
            dst, = choices
        # These archived compiler records carry the field kind but no
        # destination symbol. Keep that distinction explicit.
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
    families_ = families(frames, read, rows)
    jobs = {}
    for seed in SEEDS:
        ref = rows[seed]
        h = ref["source"]["body_sha256"]
        known = {v for v, r in rows.items() if r["source"]["body_sha256"] == h}
        group = known | set(EXTRA.get(seed, ()))
        raw, refs, _ = source(ref, files)
        require(len(known) >= 2 and not group.intersection(jobs), "source cohort")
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
    require(len(jobs) == 90 and len(set(jobs)-set(rows)) == 8, "cohorts")
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, group, seed) in sorted(jobs.items()):
        raw, refs, name = source(row, files)
        fields, witness = predict(va, group, families_, refs, read)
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
        build = dict(source=row["source"], relocations=row["relocations"], symbol=name, fields=fields,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component=row["component"],
                    dependency=row["dependency"], builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        if va in rows:
            info.update(id=row["id"], status="upgrade", prior_sha256=digest(raw))
        else:
            info.update(id=f"node115-tokio-peer-{va:x}", status="new")
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=PINS, families=families_,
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
