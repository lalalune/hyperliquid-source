"""Place fifteen archived Tokio task constructors through fourteen independent dispatch pairs."""
import runpy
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


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


helper = HERE.parent/"RE-002-node115-tokio-owned-link/rebuild.py"
require(digest(helper.read_bytes().rstrip()+b"\n") ==
        "6749d3e80adf4484409ab24120229897af17ed3c8812f685a659d49cb328a71f", "binding helper")
shared = runpy.run_path(str(helper))
apply, predict, anchors = (shared[k] for k in ("apply", "predict", "anchors"))
source = shared["source"]
PINS = {name: h for name, h in shared["PINS"].items() if "wave17-" not in name}
PINS.update({
    "RE-002-node115-rust-tls-runtime-census/bodies.bin":
        "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    "RE-002-node115-rust-tls-runtime-census/census.json":
        "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
    "RE-002-node115-rust-vendor-wave5-census/bodies.bin":
        "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    "RE-002-node115-rust-vendor-wave5-census/census.json":
        "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
})


def paired(elf, frames, read, rows):
    support, decode, _, ptr = anchors(elf, frames, read, rows)
    schedules = [0x2b2d660, 0x2b2d640]
    tables = []
    for schedule in schedules:
        group = sorted(a-8 for a, dest in ptr.items() if dest == schedule
                       and all(ptr.get(a-8+j*8) in frames for j in range(7)))
        require(len(group) == 14, "scheduler tables")
        tables.append(group)

    def branch(v, lo, hi):
        call, = [(p, dst) for p, dst in decode(v)["calls"] if lo <= dst < hi]
        return call

    dispatch = [0x2a5ed30, 0x2b73c20, 0x2787520, 0x2b0cc50, 0x2787490, 0x27874c0, 0x27874f0,
                0x2a66330, 0x2b13a30, 0x2ad6560, 0x2787460, 0x2ad5980, 0x2787550, 0x2b13c40]
    arms, families = [], [[], []]
    for v in dispatch:
        p, a = branch(v, 0x2b3e8b0, 0x2b3f5d0)
        q, b = branch(v, 0x2b3f5d0, 0x2b404b0)
        require((len(read(a)), len(read(b))) == (227, 269), "wrapper pair")
        x, left = branch(a, 0x2cd0b60, 0x2cd3aa0)
        y, right = branch(b, 0x2cd0b60, 0x2cd3aa0)
        arms.append([v, p, a, x, left, q, b, y, right])
        families[0].append(left)
        families[1].append(right)
    exclude = {v for group in families for v in group}
    require(len(exclude) == 28, "paired constructors")
    by_size = {}
    for v, (end, _) in frames.items():
        if v not in exclude:
            by_size.setdefault(end-v, []).append(v)
    proof = dict(slots=support["slots"], methods=support["methods"], schedules=schedules,
                 tables=tables, families=families, arms=arms)
    return proof, decode, by_size, ptr


def rebuild(args, pins=PINS, expected=15):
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
    for v, r in rows.items():
        if not 0x2cd0b60 <= v < 0x2cd3aa0:
            continue
        if r["source"]["path"] not in files:
            continue
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            continue
        raw, refs, name = source(r, files)
        require(r["end"] == frames[v][0] == v+len(raw) and "4bind" in name, "FDE")
        jobs[v] = r, raw, refs, name
    require(len(jobs) == expected, "binding methods")
    proof, decode, by_size, ptr = paired(elf, frames, read, rows)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        fields, witness = predict(va, jobs, read, proof, decode, by_size, ptr)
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
        wrong_choices = [[witness["key"], x] for _, _, x in witness["used"]]
        wrong_choices.append([len(raw)-18, witness["original"]["start"]])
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
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=pins, proof=proof,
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
