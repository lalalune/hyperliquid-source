"""Reconstruct Tokio task join, completion and shutdown from archived compiler sections."""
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

    harness = {r["start"]: job(i) for i, r in enumerate(rows) if r["crate"] == "tokio"
               and "7harness20Harness" in r["source_symbol"]}
    polls = {u: job for u, job in harness.items() if "4poll17h" in job[3]}
    jobs = {u: job for u, job in harness.items() if u not in polls}
    require((len(polls), len(jobs)) == (21, 56), "cohort")

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    def resolve(u):
        if u in frames and frames[u][0]-u == 5 and read(u)[0] == 0xe9:
            return operand(u, 1)
        return u

    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    associations, tables = {}, []
    roles = ("join", "complete", "shutdown")
    for p, a in sorted(dynamic.items()):
        poll = resolve(a)
        if poll not in polls:
            continue
        refs = polls[poll][2]
        keys = (9, 10, 13) if len(refs) == 44 else (4, 5, 8)
        sites = {role: [poll, refs[j][0]] for role, j in zip(("cell", "stage", "complete"), keys)}
        join = resolve(dynamic[p+32])
        shutdown = resolve(dynamic[p+48])
        complete = operand(*sites["complete"])
        cell, stage = [operand(*sites[role]) for role in ("cell", "stage")]
        tables.append(dict(slot=p, poll=poll, join=join, shutdown=shutdown, complete=complete,
                           stage=stage, cell=cell))
        for u, role in zip((join, complete, shutdown), roles):
            if u in jobs:
                require(u not in associations, "duplicate method")
                associations[u] = role, sites
    require(set(associations) == set(jobs) and len(tables) == len(polls), "dispatch coverage")

    # The two additional complete triples supply the common, non-task-specific sites.
    donors = [t for t in tables if all(t[r] not in jobs for r in roles)]
    require(len(donors) == 2, "disjoint dispatch triples")
    layout = {
        "join": ["stage", 164, 171, 182, "cell", 212, 219, 230, 249, 258, 265, 281, 292, 354, 406, 414],
        "shutdown": ["stage", "stage", "complete", "cell", 197, 204, 215, 224, 231, 244, 252],
        "complete": ["stage", 240, "cell", 318, 325, 336, 343, 350, 361, 383, 410, 417, 428, 442,
                     457, 464, 471, 482, 491, 503, 512, 524, 530, 554, 561, 577, 588, 648, 698, 706],
    }
    proof = dict(tables=tables, donors=[t["slot"] for t in donors], layout=layout)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        role, sites = associations[va]
        plan = layout[role]
        require(role in name, "compiler symbol")
        if role == "join" and len(raw) == 417:
            plan = plan[:1]+plan[4:8]+plan[1:4]+plan[8:]
        if role == "complete" and len(raw) == 584:
            plan = plan[:1]+plan[2:13]+plan[15:]
        support, fields, wrong_choices, assignments = [], [], [], []
        for (p, k, add), key in zip(refs, plan, strict=True):
            if isinstance(key, str):
                evidence = [sites[key]]
                dst = operand(*sites[key])
                options = sorted({t[key] for t in tables})
                wrong_choices.extend((p, d) for d in options if d != dst)
                assignments.append([p, key])
            else:
                evidence = [[t[role], key] for t in donors]
                if k == 23:
                    dst, = {struct.unpack_from("<i", read(u), q)[0]-add for u, q in evidence}
                    require(all(u not in jobs for u, q in evidence) and dst < 0, "TLS")
                else:
                    dst, = {operand(u, q) for u, q in evidence}
            support.append([p, evidence])
            fields.append([p, k, None, dst, add])
        witness = dict(start=va, role=role, assignments=assignments, support=support)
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
