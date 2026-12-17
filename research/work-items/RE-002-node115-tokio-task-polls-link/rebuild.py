"""Reconstruct Tokio task polls from archived compiler sections."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_REG
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "research/work-items/RE-002-i3929-tokio-rayon-vtable-census/"
PINS = {
    BASE+"census.json": "9451e37a1e4853a436118bb3e167ff99ae5141e7308308452c5a7b6e4f38ac92",
    BASE+"bodies.bin": "310a2e6cd13a368d67ec834bf7321e473ffb3b46edca4759d0e5b1862884f267",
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


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add if k == 23 else dst+add-va-p)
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

    inputs = {key: checked(args.input_root/key, value) for key, value in PINS.items()}
    table = BASE+"census.json"
    source = BASE+"bodies.bin"
    payload = inputs[source]
    doc = json.loads(inputs[table])
    require(doc["target_sha256"] == TARGET and doc["bodies_sha256"] == digest(payload), "census")
    rows = doc["records"]

    def job(i):
        r = rows[i]
        va = r["start"]
        start, n = r["source_offset"], r["source_body_len"]
        raw = payload[start:start+n]
        require(r["crate"] == "tokio" and r["crate_version"] == "1.53.1", "upstream crate")
        require(len(raw) == n and digest(raw) == r["source_body_sha256"], "compiler image")
        require(frames[va][0] == r["end"] == va+n, "full extent")
        rel = dict(path=table, pointer=["records", i, "relocations"])
        src = dict(path=source, encoding="binary", offset=start, body_sha256=digest(raw), length=n)
        row = dict(id=r["id"], target_body_sha256=r["target_body_sha256"],
                   source=src, relocations=rel, component=r["component"], dependency=r["dependency"])
        refs = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(all(f["width"] == 4 for f in r["relocations"]), "compiler field widths")
        require(all(((k == 23 and a in (0, 8)) or (k in (2, 4, 9) and a in (-4, 12))) and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["source_symbol"]

    jobs = {r["start"]: job(i) for i, r in enumerate(rows) if r["crate"] == "tokio"
            and "7harness20Harness" in r["source_symbol"] and "4poll17h" in r["source_symbol"]}
    require(len(jobs) == 21, "poll cohort")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    def resolve(u):
        if u in frames and frames[u][0]-u == 5 and read(u)[0] == 0xe9:
            return operand(u, 1)
        return u

    # Find both adjacent four-way jump tables using only unlinked poll instructions.
    first, heads, jumps = {}, {}, {}
    for va, (_, raw, _, _) in jobs.items():
        code = list(decoder.disasm(raw, va))
        heads[va] = {ins.address for ins in code}
        first[next(ins.address+ins.size for ins in code
                   if ins.mnemonic == "jmp" and ins.operands[0].type == X86_OP_REG)] = va
    ro = elf.get_section_by_name(".rodata")
    blob = ro.data()
    for j, (delta,) in enumerate(struct.iter_unpack("<i", blob)):
        p = ro["sh_addr"]+4*j
        if p+delta not in first or 4*j+32 > len(blob):
            continue
        va = first[p+delta]
        states = [p+16*(k//4)+d for k, d in enumerate(struct.unpack_from("<8i", blob, 4*j))]
        if set(states) <= heads[va]:
            require(va not in jumps, "ambiguous jump tables")
            jumps[va] = dict(base=p, states=states)
    require(set(jumps) == set(jobs), "dispatch tables")

    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    links = {}
    for slot, entry in sorted(dynamic.items()):
        va = resolve(entry)
        if va not in jobs:
            continue
        schedule = dynamic[slot+8]
        shutdown = resolve(dynamic[slot+48])
        size = frames[shutdown][0]-shutdown
        start, again, finish, drop = {
            247: (102, 144, 152, 175),
            246: (102, 144, 159, 174),
            256: (102, 153, 161, 184),
            262: (111, 153, 161, 190),
        }[size]
        stage, = {operand(shutdown, p) for p in (start, again)}
        specific = {"cell": [[shutdown, drop]], "complete": [[shutdown, finish]],
                    "stage": [[shutdown, start], [shutdown, again]]}
        n = frames[schedule][0]-schedule
        if n == 21:
            specific["schedule"] = [[schedule, 17]]
        else:
            location, call = {26: (17, 22), 67: (48, 58)}[n]
            specific["location"] = [[schedule, location]]
            specific["schedule"] = [[schedule, call]]
        require(va not in links, "ambiguous poll")
        links[va] = dict(slot=slot, shutdown=shutdown, schedule=schedule, stage=stage, specific=specific)

    def direct_calls(u):
        require(u not in jobs, "independent core")
        return [i.operands[0].imm for i in decoder.disasm(read(u), u)
                if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM and i.operands[0].imm in frames]

    cores = {u: direct_calls(u) for u, (end, _) in frames.items() if end-u in (278, 284, 386, 415)}
    for t in links.values():
        stage = t["stage"]
        if len(read(stage)) == 249:
            helper, = set(direct_calls(stage))
            core, = [u for u, calls in cores.items() if len(read(u)) == 386 and helper in calls]
        else:
            core, = [u for u, calls in cores.items() if stage in calls]
        t["core"] = core

    shared = [0x1479a20, 0x147b270]
    base_plan = ["jump", 122, "core", "jump", "location", "schedule", 436, 443, 454,
                 "cell", "stage", "stage", "stage", "complete", "stage", 657, 664, 675, 682,
                 689, 700, 707, 714, 725, 732, 739, 750, 764, 771, 787, 798, 858, 908, 916,
                 925, 932, 945, 953, "stage", 998, 1005, 1018, 1026, 1042]
    proof = dict(links=links, jumps=jumps, shared=shared)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        t = links[va]
        support, fields, wrong_choices, choices = [], [], [], []
        plan = base_plan
        if len(raw) == 1003:
            plan = plan[:4]+plan[9:27]+["schedule"]+plan[27:]
        for (p, k, add), key in zip(refs, plan, strict=True):
            if key in ("jump", "core"):
                if key == "jump":
                    dst = jumps[va]["base"]
                    pool = {j["base"] for j in jumps.values()}
                else:
                    dst = t["core"]
                    pool = {j["core"] for j in links.values()}
                choices.append([p, key])
                wrong_choices.extend((p, u) for u in sorted(pool) if u != dst)
            else:
                sites = t["specific"][key] if isinstance(key, str) else [[u, key] for u in shared]
                if k == 23:
                    dst, = {struct.unpack_from("<i", read(u), q)[0]-add for u, q in sites}
                    require(all(u not in jobs for u, q in sites), "TLS")
                else:
                    dst, = {operand(u, q) for u, q in sites}
                support.append([p, sites])
            fields.append([p, k, None, dst, add])
        witness = dict(start=va, support=support, choices=choices)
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
    report = dict(target_sha256=TARGET, pins=PINS, proof=proof,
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
