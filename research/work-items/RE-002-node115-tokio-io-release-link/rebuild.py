"""Reconstruct Tokio IO deregistration and PollEvented cleanup from archived compiler sections."""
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
    "RE-002-node115-rust-vendor-wave6-census/bodies.bin":
        "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f",
    "RE-002-node115-rust-vendor-wave6-census/census.json":
        "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
    "RE-002-node115-rust-tls-runtime-census/bodies.bin":
        "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    "RE-002-node115-rust-tls-runtime-census/census.json":
        "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
}
DEREGISTER = [0x156ef90, 0x172cfc0, 0x2a00a30, 0x2e74160, 0x5964710]
DROP = [0x14cea00, 0x16fbe00, 0x26eace0, 0x26ead80, 0x4ee5320, 0x4ee53c0]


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


def pools(frames, read, rows):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    variants = {}
    for n in (206, 209):
        def shape(v):
            raw = bytearray(read(v))
            for i in decoder.disasm(raw, v):
                if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands):
                    p, width = i.address-v+i.disp_offset, i.disp_size
                elif (i.mnemonic == "call" or i.mnemonic.startswith("j")) and i.operands[0].type == X86_OP_IMM:
                    if v <= i.operands[0].imm < v+n:
                        continue
                    p, width = i.address-v+i.imm_offset, i.imm_size
                else:
                    continue
                raw[p:p+width] = bytes(width)
            return digest(raw)

        seeds = [v for v, r in rows.items() if r["end"]-v == n and "drop_in_place$LT$std..io..error..Error$GT$"
                 in r["label"] and v in frames and r["end"] == frames[v][0]]
        require(len(seeds) > 2, "independent error helper anchors")
        common, = {shape(v) for v in seeds}
        bodies = sorted(v for v, (end, _) in frames.items() if end-v == n and shape(v) == common)
        require(set(seeds) <= set(bodies), "complete error helper family")
        variants[n] = dict(seeds=sorted(seeds), bodies=bodies, shape=common)
    return variants


def predict(va, group, jobs, read, variants):
    _, raw, refs, _ = jobs[va]
    key = 15 if group == DEREGISTER else 1
    peers = sorted(set(group)-{va})
    support, fields, choices, topology = [], [], [], []
    for j, (p, k, add) in enumerate(refs):
        donors = []
        for u in peers:
            fs = jobs[u][2]
            require(len(fs) == len(refs) and fs[j][1] == k, "relocation profile")
            if j != key or len(jobs[u][1]) == len(raw):
                donors.append([u, fs[j][0]])
        if j == key:
            n, = {len(read(pc(read(u), u, q))) for u, q in donors}
            pool = variants[n]["bodies"]
            require(donors and all(pc(read(u), u, q) in pool for u, q in donors), "helper witnesses")
            dst = max(v for v in pool if v < va)
            choices.extend((p, v) for v in pool if v != dst)
            topology.append([p, n, donors])
        elif j == 0 and group == DROP:
            dst = min(DEREGISTER, key=lambda v: abs(va-v))
            choices.extend((p, v) for v in DEREGISTER if v != dst)
        else:
            dst, = {pc(read(u), u, q) for u, q in donors}
            support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, topology=topology, support=support), choices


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
    proof = pools(frames, read, rows)
    groups = {"17deregister_source": DEREGISTER, "PollEvented": DROP}
    for name, values in groups.items():
        for v in values:
            r = rows[v]
            raw, refs, sym = source(r, files)
            require(name in sym and r["end"] == frames[v][0] == v+len(raw), "census method")
            jobs[v] = r, raw, refs, sym
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        fields, witness, wrong_choices = predict(va, DEREGISTER if va in DEREGISTER else DROP, jobs, read, proof)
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
