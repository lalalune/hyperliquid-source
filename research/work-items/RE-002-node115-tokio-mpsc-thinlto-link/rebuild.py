"""Rebuild five ThinLTO Tokio MPSC candidates and check all predecessor fields."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = "f675fbcda6cbadb1e9be5dd024e6d79175cb7189e8df359bb9d87f93352e8165"


PINS = {
    "RE-002-node115-thinlto-wave2-census/bodies.bin":
        "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    "RE-002-node115-thinlto-wave2-census/census.json":
        "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    "RE-002-node115-thinlto-wave3-census/bodies.bin":
        "87ea236a3630be1723a4da484667778997fee6e842c4eb7f9e405f73ffc5bbf1",
    "RE-002-node115-thinlto-wave3-census/census.json":
        "b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63",
}
PREVIOUS = "2a9221cabfe5427ab3051f176c2d1c7dc300681f897eed0b7a9ba438e700834b"
SLOTS = "research/work-items/RE-002-node115-thinlto-external-slots-link"
SLOT_CODE = "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43"
SLOT_REPORT = "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"
CENSUS = "3f86a1930966d0b1c48d82a42879add0474ab04ca72201cedbae6ecb71364579"
GROUPS = {
    "11Tx$LT$T$GT$5close": [0x2e99c00, 0x581b8c0, 0x581c6c0],
    "11Rx$LT$T$GT$3pop": [0x2e99a10, 0x5819f10],
}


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


def anchors(elf, read):
    ptr = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    pools = {}
    for label, suffix, line, column in (
        ("block", b"/tokio/src/sync/mpsc/block.rs", 361, 36),
        ("list", b"/tokio/src/sync/mpsc/list.rs", 416, 45),
    ):
        where = []
        for t, addr in ptr.items():
            if not 0x63f0000 <= t < 0x64d0000 or not 0x400000 <= addr < 0x500000:
                continue
            pos = next(elf.address_offsets(t))
            n, i, j = struct.unpack_from("<QII", elf.stream.getbuffer(), pos+8)
            if not (i == line and j == column and len(suffix) <= n <= 256):
                continue
            off = next(elf.address_offsets(addr))
            if bytes(elf.stream.getbuffer()[off:off+n]).endswith(suffix):
                where.append(t)
        require(len(where) == 5, "five location records")
        pools[label] = sorted(where)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    callers = []
    for v in (0x14e2080, 0x16f6460, 0x2ccf750, 0x581a2d0):
        ins, = [i for i in decoder.disasm(read(v), v) if i.mnemonic == "lea"
                and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base == X86_REG_RIP
                and i.address+i.size+i.disp in pools["block"]]
        callers.append([v, ins.address-v+ins.disp_offset, ins.address+ins.size+ins.disp])
    require([d for _, _, d in callers] == pools["block"][:3]+pools["block"][4:], "held-out location")
    receivers = []
    for v in (0x14e2430, 0x16f6810, 0x2cce430, 0x58189f0):
        ins, = [i for i in decoder.disasm(read(v), v) if i.mnemonic == "lea"
                and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base == X86_REG_RIP
                and i.address+i.size+i.disp in pools["list"]]
        receivers.append([v, ins.address-v+ins.disp_offset, ins.address+ins.size+ins.disp])
    require([d for _, _, d in receivers] == pools["list"][:3]+pools["list"][4:], "list order")
    return dict(pools=pools, callers=callers, receivers=receivers)


def roles(group, fs):
    kinds = [k for p, k, add in fs]
    if "Rx" in group:
        require(kinds in ([9, 9, 2, 9], [9, 2, 9]), "receiver profile")
        return [0, 2, 3] if len(fs) == 3 else list(range(4))
    return list(range(len(fs)))


def predict(va, jobs, read, proof, groups):
    _, raw, refs, name = jobs[va]
    group, = [g for g in groups if va in groups[g]]
    roles_va = roles(group, refs)
    support, fields = [], []
    # The adjacent 485- and 443-byte FDEs occupy the fourth group.
    # Identify its references by elimination against the other four.
    if va >= proof["receivers"][-1][0]:
        index = proof["pools"]["list"].index(proof["receivers"][-1][2])
    else:
        require(proof["callers"][-2][0] < va < proof["receivers"][-1][0], "intervening group")
        missing, = set(range(5))-{proof["pools"]["block"].index(d) for _, _, d in proof["callers"]}
        index = missing
    choices = []
    for (p, k, add), role in zip(refs, roles_va, strict=True):
        if k == 2:
            pool = proof["pools"]["list" if "Rx" in group else "block"]
            dst = pool[index]
            choices = [(p, d) for d in pool if d != dst]
        else:
            donors = []
            for v, fs in proof["peers"][group]:
                keys = roles(group, fs)
                if role in keys:
                    q, kind, _ = fs[keys.index(role)]
                    require(kind == k, "profile")
                    donors.append((v, q))
            dst, = {pc(read(u), u, q) for u, q in donors}
            support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, group=group, support=support, index=index), choices


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def original_candidates(args, pins=PINS, groups=GROUPS):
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
    proof = anchors(elf, read)
    for name, values in groups.items():
        for v in values:
            r = rows[v]
            raw, refs, sym = source(r, files)
            require(name in sym and r["end"] == frames[v][0] == v+len(raw), "census method")
            jobs[v] = r, raw, refs, sym
    require(not {v for v, _, _ in proof["callers"]}.intersection(jobs), "separate location anchors")
    require(not {v for v, _, _ in proof["receivers"]}.intersection(jobs), "separate list anchors")
    middle = sorted(v for v in jobs if v < proof["receivers"][-1][0])
    a, b = middle
    require((len(read(a)), len(read(b))) == (485, 443) and (frames[a][0]+15) & ~15 == b, "adjacent group")
    path = HERE.parent/"RE-002-node115-tokio-mpsc-census-link/linked-comparison.json"
    prior = json.loads(checked(path, CENSUS))
    peers = {}
    for group in groups:
        selected = []
        for r in prior["records"]:
            build, = r["builds"]
            if group not in build["symbol"]:
                continue
            u = r["start"]
            require(u not in jobs and digest(read(u)) == r["sha256"], "independent donor")
            selected.append([u, [[p, k, add] for p, k, _, _, add in build["fields"]]])
        require(len(selected) == 3, "three donors")
        peers[group] = selected
    proof["peers"] = peers
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        fields, witness, wrong_choices = predict(va, jobs, read, proof, groups)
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
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=pins, proof=proof, groups=groups,
                  records=records, predictions=predictions, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


def registry(path, h):
    return {r["id"]: r for r in json.loads(checked(path, h))["windows"] if r["target"] == "node115"}


def rebuild(args):
    # Complete all independent predictions before opening any partially
    # linked bodies. Only archived compiler sections enter the predictor.
    images = original_candidates(args)
    code = images["linked-code.bin"]
    report = json.loads(images["linked-comparison.json"])
    root = args.input_root
    original = registry(root/"research/byte-windows.json", report["registry_sha256"])
    prior = registry(root/"previous.json", PREVIOUS)
    linked = checked(root/SLOTS/"linked-code.bin", SLOT_CODE)
    slots = json.loads(checked(root/SLOTS/"linked-comparison.json", SLOT_REPORT))
    report["history"] = dict(registry=PREVIOUS, code=SLOT_CODE, report=SLOT_REPORT)
    for rec in report["records"]:
        old = prior[rec["id"]]
        require(old.get("prior_candidate", old) == original[rec["id"]], "original candidate")
        build, = rec["builds"]
        pos, n, va = rec["offset"], rec["length"], rec["start"]
        image = code[pos:pos+n]
        src = build["source"]
        raw = (root/src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
        require(digest(raw) == rec["unlinked_sha256"], "original image")
        if "prior_candidate" in old:
            prev = old["source"]
            ref = old["relocations"]
            require(prev["path"] == SLOTS+"/linked-code.bin"
                    and ref["path"] == SLOTS+"/linked-comparison.json", "slot inputs")
            index = ref["pointer"][1]
            spec = slots["records"][index]
            require(ref["pointer"] == ["records", index, "relocations"]
                    and spec["id"] == rec["id"] and spec["unlinked_sha256"] == digest(raw)
                    and spec["target_body_sha256"] == rec["sha256"], "slot record")
            seen = linked[prev["offset"]:prev["offset"]+n]
            require(prev["offset"] == spec["source_offset"] and digest(seen) ==
                    spec["source_body_sha256"] == prev["body_sha256"], "previous image")
            placed = spec["placed"]
            remaining = [r["offset"] for r in spec["relocations"]]
            require(sorted(placed+remaining) == sorted(f[0] for f in build["fields"]), "partition")
            subset = [f for f in build["fields"] if f[0] in placed]
            require(len(placed) == len(subset) and apply(raw, va, subset) == seen, "previous predictions")
            require(all(image[p:p+4] == seen[p:p+4] for p in placed), "prior operands")
            require(sum(a == b for a, b in zip(image, seen)) == spec["after"], "prior comparison")
        else:
            raise ValueError("missing partial predecessor")
        rec["previous"] = dict(index=index, placed=placed, sha256=digest(seen),
                               equal_bytes=sum(a == b for a, b in zip(image, seen)))
    require(sum(r["previous"]["index"] is not None for r in report["records"]) == 5, "predecessors")
    images["linked-comparison.json"] = (json.dumps(report, separators=(",", ":"))+"\n").encode()
    return images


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
