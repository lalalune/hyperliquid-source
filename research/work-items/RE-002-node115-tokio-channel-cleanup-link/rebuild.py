"""Reconstruct Tokio channel and task cleanup from archived compiler sections."""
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
    "RE-002-node115-rust-tls-runtime-census/bodies.bin":
        "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    "RE-002-node115-rust-tls-runtime-census/census.json":
        "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
}
CHANNEL = [0x14e22f0, 0x16f66d0]
INNER = [0x14d4a80, 0x16f3020]
GUARD = [0x14d4c20, 0x16f31d0]
DRAIN = [0x2cdac20, 0x5aab990]
ABORT = [0x2b171b0, 0x2b174b0]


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


def predict_all(jobs, read, frames, elf):
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    unwind, = {pc(read(u), u, len(read(u))-10) for u in (0x15fb550, 0x15fb750)}

    def calls(u):
        result = []
        for i in decoder.disasm(read(u), u):
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                require(i.imm_size == 4, "near call")
                if i.operands[0].imm != unwind:
                    result.append((u, i.address-u+i.imm_offset, i.operands[0].imm))
        return result

    tables, roles = [], {}
    for va in ABORT:
        slot, = [s for s, v in rel.items() if v == va]
        siblings = [rel[slot+t] for t in (-40, -24, -8, 8)]
        require(not set(siblings).intersection(jobs), "disjoint vtable siblings")
        edges = [calls(u) for u in siblings]
        shared, = set.intersection(*[{d for _, _, d in group} for group in edges])
        support = [[u, p] for group in edges for u, p, dst in group if dst == shared]
        require(shared in frames, "cell helper")
        roles[va] = {0: support}
        tables.append([slot, siblings, shared])

    parents = []
    for rank, va in enumerate(GUARD):
        parent = [0x14e3600, 0x16fb9f0][rank]
        require(parent not in jobs, "parent")
        links = calls(parent)
        require(links[-1][2] == va, "drop guard")
        pop = links[0][2]
        payload, = {dst for u, p, dst in links[:-1] if dst != pop}
        first = [[u, p] for u, p, d in links if d == pop]
        other = [[u, p] for u, p, d in links if d == payload]
        require(len(first) == 3 and len(other) in (2, 4), "receiver parent")
        roles[va] = ({0: first, 1: first, 2: other} if len(other) == 2 else
                     {0: first, 1: other, 2: first, 3: other})
        inner = min(INNER, key=lambda addr: abs(addr-va))
        roles[inner] = {0: first, 1: other}
        parents.append([parent, va, pop, payload])
    for va, parent in zip(DRAIN, [0x2cd9ec0, 0x5a55820], strict=True):
        links = calls(parent)
        require(parent not in jobs and links[-1][2] == va and len(links) == 5, "drain parent")
        pop, = {d for _, _, d in links[:-1]}
        providers = [[u, p] for u, p, d in links if d == pop]
        roles[va] = {0: providers, 2: providers}
        parents.append([parent, va, pop, None])
    return roles, dict(tables=tables, parents=parents)


def predict(va, group, jobs, read, roles, proof):
    _, raw, refs, _ = jobs[va]
    peer, = set(group)-{va}
    support, fields, choices = [], [], []
    for i, (p, k, add) in enumerate(refs):
        if group == CHANNEL and i == 5:
            dst = min(INNER, key=lambda u: abs(va-u))
            choices.extend((p, u) for u in INNER if u != dst)
        else:
            if i in roles.get(va, {}):
                donors = roles[va][i]
                candidates = [t[2] for t in proof["tables"]] if group == ABORT else [
                    u for parent in proof["parents"] for u in parent[2:] if u is not None]
            else:
                other = jobs[peer][2]
                index = -1 if group == GUARD else i
                q, kind, plus = other[index]
                require((kind, plus) == (k, add), "peer profile")
                donors = [[peer, q]]
                candidates = []
            require(all(va != u for u, _ in donors), "self reference")
            dst, = {pc(read(u), u, q) for u, q in donors}
            choices.extend((p, u) for u in candidates if u != dst)
            support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, support=support), choices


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
    groups = {"chan7channel": CHANNEL, "ArcInner": INNER, "Guard": GUARD,
              "mpsc..chan..Rx": DRAIN, "drop_abort_handle": ABORT}
    for name, values in groups.items():
        for v in values:
            r = rows[v]
            raw, refs, sym = source(r, files)
            require(name in sym and r["end"] == frames[v][0] == v+len(raw), "census method")
            jobs[v] = r, raw, refs, sym
    roles, proof = predict_all(jobs, read, frames, elf)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        group, = [values for values in groups.values() if va in values]
        fields, witness, wrong_choices = predict(va, group, jobs, read, roles, proof)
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
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
