"""Reconstruct Tokio and futures-channel cleanup from archived compiler sections."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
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
    "RE-002-node115-collections-peer-relocations/placed.bin":
        "69e5f4e0dd353b431347154f9c854c753c94b1e9e3584a5c4e167eb1efb369b2",
    "RE-002-node115-collections-peer-relocations/rejected.bin":
        "4f7f7d074c65d771a9d03dd4adc891958194ad6b39ccf6daae5523ca8e85627a",
    "RE-002-node115-collections-peer-relocations/comparison.json":
        "6d9ade9d378fb4931366fb9277ce05154a7aed10bb938474cd2c68cfa0baf626",
}
INNER = [0x2c8ae20, 0x2c94570]
GUARD = [0x2c918c0, 0x2c94d60]
BOUNDED = 0x15d9bc0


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
        require(k in (2, 4, 9, 22) and (f["width"], f["addend"]) == (4, -4)
                and raw[p:p+4] == bytes(4), "compiler relocation")
        fields.append((p, k, f["addend"]))
    return raw, fields, sym


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def predict_all(read, jobs):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def direct(u):
        ans = []
        for i in decoder.disasm(read(u), u):
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                ans.append([u, i.address-u+i.imm_offset])
        return ans

    def targets(group):
        return [pc(read(u), u, p) for u, p in group]

    first, second = 0x2cda700, 0x2cda240
    a, b = direct(first), direct(second)
    require(len(a) == 4 and len(b) == 7 and targets(a[-2:])[0] == GUARD[0]
            and targets(b[-2:])[0] == GUARD[1], "guard callers")
    small = a[:2]
    large = [b[i] for i in (0, 2, 3)]
    payload = [b[i] for i in (1, 4)]
    release = [[0x14d4a80, 92], [0x16f3020, 94]]
    cleanup = [[0x14d4a80, 193], [0x16f3020, 211]]
    guard = [[0x14d4c20, 134], [0x16f31d0, 131]]
    unwind = [a[-1], b[-1]]
    predicted = {
        INNER[0]: [small, release, unwind, cleanup],
        INNER[1]: [large, payload, release, unwind, cleanup],
        GUARD[0]: [small, guard],
        GUARD[1]: [large, large, payload, guard],
    }
    raw = jobs[BOUNDED][1]
    peers = (0x1713d70, 0x29e26c0)
    refs = jobs[BOUNDED][2]
    for u in peers:
        check = bytearray(read(u))
        for p, _, _ in refs:
            check[p:p+4] = bytes(4)
        require(check == raw, "bounded source witness")
    predicted[BOUNDED] = [[[u, p] for u in peers] for p, _, _ in refs]
    candidates = [targets(g)[0] for g in (small, large, payload)]
    require(len(set(candidates)) == 3, "separate roles")
    return predicted, dict(parents=[first, second], candidates=candidates)


def predict(va, jobs, read, roles, proof):
    _, raw, refs, _ = jobs[va]
    support, fields, choices = [], [], []
    for (p, k, add), donors in zip(refs, roles[va], strict=True):
        require(len(donors) >= 2 and all(u not in jobs for u, q in donors), "disjoint witnesses")
        dst, = {pc(read(u), u, q) for u, q in donors}
        if dst in proof["candidates"]:
            choices.extend((p, u) for u in proof["candidates"] if u != dst)
        support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, support=support), choices


def previous(files, info, raw, fields, image):
    va = info["start"]
    name = "research/work-items/RE-002-node115-collections-peer-relocations/"
    prior = files[name+"comparison.json"]
    require(prior["target_sha256"] == TARGET, "prior target")
    index = {INNER[1]: 496, GUARD[1]: 497}[va]
    slot = prior["records"][index]
    require((slot["start"], slot["id"], slot["end"], slot["fde"], slot["target_body_sha256"],
             slot["unlinked_sha256"]) == (va, info["id"], info["end"], info["fde"],
                                           info["sha256"], digest(raw)), "prior record")
    remaining = {f["offset"] for f in slot["relocations"]}
    earlier = [f for f in fields if f[0] not in remaining]
    placed = [f[0] for f in earlier]
    pos, n = slot["source_offset"], len(raw)
    candidate = files[name+"placed.bin"][pos:pos+n]
    require(candidate == apply(raw, va, earlier) and digest(candidate) == slot["source_body_sha256"],
            "prior fields reproduced")
    require([i for i in range(n) if candidate[i] != image[i]] == slot["raw_difference_offsets"], "prior diff")
    require(all(candidate[p:p+4] == image[p:p+4] for p in placed), "retained bytes")
    trial = [f.copy() for f in fields]
    for f, dst in zip(trial, slot["destinations"], strict=True):
        f[3] = dst
    rejected = apply(raw, va, trial)
    start = slot["rejected_offset"]
    require(files[name+"rejected.bin"][start:start+n] == rejected and digest(rejected) == slot["trial_sha256"],
            "archived rejected trial")
    require([i for i in range(n) if rejected[i] != image[i]] == slot["trial_difference_offsets"], "rejected diff")
    return dict(index=index, placed=placed, remaining=sorted(remaining), sha256=digest(candidate),
                equal_bytes=sum(a == b for a, b in zip(image, candidate)), rejected_sha256=digest(rejected))


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def rebuild(args, pins=PINS):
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
    for path, sha in pins.items():
        name = "research/work-items/"+path
        body = checked(args.input_root/name, sha)
        files[name] = json.loads(body) if path.endswith(".json") else body
    ledger = json.loads(checked(args.input_root/"research/byte-windows.json", REGISTRY))
    rows = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    jobs = {}
    groups = {"BoundedInner": [BOUNDED], "ArcInner": INNER, "Guard": GUARD}
    for name, values in groups.items():
        for v in values:
            r = rows[v]
            raw, refs, sym = source(r, files)
            require(name in sym and r["end"] == frames[v][0] == v+len(raw), "census method")
            jobs[v] = r, raw, refs, sym
    roles, proof = predict_all(read, jobs)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        fields, witness, wrong_choices = predict(va, jobs, read, roles, proof)
        predictions.append(witness)
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        require(digest(image) == row["target_body_sha256"], "target digest")
        controls = []
        for i, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        for key, other in wrong_choices:
            trial = [r.copy() for r in fields]
            j, = [j for j, field in enumerate(fields) if field[0] == key]
            trial[j][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "other destination")
            alternatives.append([va, key, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(source=row["source"], relocations=row["relocations"], symbol=name, fields=fields,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component=row["component"],
                    dependency=row["dependency"], builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        info.update(id=row["id"], status="upgrade", prior_sha256=digest(raw))
        if va in (INNER[1], GUARD[1]):
            info["previous"] = previous(files, info, raw, fields, image)
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=pins, proof=proof, groups=groups,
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
