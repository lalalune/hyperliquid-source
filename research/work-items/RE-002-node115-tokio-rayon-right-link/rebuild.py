"""Reconstruct ten right-hand Rayon stack jobs from archived compiler sections."""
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
        if k == 22:
            relax = {"488b05": "48c7c0", "48033d": "488dbf", "4c8b3d": "49c7c7"}
            image[p-3:p] = bytes.fromhex(relax[image[p-3:p].hex()])
            struct.pack_into("<i", image, p, dst)
        else:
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
        require(r["crate"] in ("crossbeam-epoch", "crossbeam-deque", "rayon", "rayon-core"), "upstream crate")
        require(len(raw) == n and digest(raw) == r["source_body_sha256"], "compiler image")
        require(frames[va][0] == r["end"] == va+n, "full extent")
        rel = dict(path=table, pointer=["records", i, "relocations"])
        src = dict(path=source, encoding="binary", offset=start, body_sha256=digest(raw), length=n)
        row = dict(id=r["id"], target_body_sha256=r["target_body_sha256"],
                   source=src, relocations=rel, component=r["component"], dependency=r["dependency"])
        refs = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(all(f["width"] == 4 for f in r["relocations"]), "compiler field widths")
        require(all(((k == 23 and a in (0, 8)) or (k in (2, 4, 9, 22) and a in (-4, 4))) and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["source_symbol"]

    workers = [(0x3b91300, 158), (0x3b918a0, 158), (0x3b91590, 144), (0x3b91d80, 144),
               (0x3b913e0, 144), (0x3b91bd0, 158), (0x59edd40, 120), (0x59ee3c0, 120),
               (0x59eeab0, 120), (0x59eef80, 120)]
    jobs = {r["start"]: job(i) for i, r in enumerate(rows)
            if 120 <= i <= 162 and r["source_body_len"] in (589, 533)}

    def operand(u, q):
        require(u not in jobs, "measured witness")
        return pc(read(u), u, q)

    links, locations, derived, pool = [], {}, {}, {}
    for u, a in workers:
        early = len(read(u)) == 215
        x, y, b = (199, 209, 168) if early else (158, 181, 140)
        left = operand(operand(u, x), a)
        right = operand(operand(u, y), b)
        v, peer = right, left
        require(v in jobs and peer not in jobs, "complement")
        links.append([u, x, a, y, b, v, peer])
        if early:
            helper = [operand(peer, q) for q in (156, 226)]
            shared = [117, None, None, 324, 351, 370, 377, 388, 397, 403, 432, 440, 490, 498, 507, 514, 527, 535]
            anchor = 0x3716bf0
        else:
            helper = [operand(peer, 112)]
            shared = [37, None, 283, 303, 330, 349, 356, 367, 376, 382, 558, 411, 419, 468, 476, 485, 492, 505, 513]
            anchor = 0x5660010
        pool[v] = helper
        locations[v] = {p: [(anchor, q)] for (p, k, add), q in zip(jobs[v][2], shared, strict=True) if q}
        if not early:
            locations[v][189], locations[v][396] = [(0x5660430, 283)], [(0x5660430, 558)]
    require(len(pool) == len(jobs) == 10, "complete pairing")
    for v, targets in pool.items():
        derived[v] = {}
        for j, target in enumerate(targets):
            options = sorted({x[j] for x in pool.values() if len(x) == len(targets)})
            derived[v][jobs[v][2][1+j][0]] = target, options
    proof = dict(workers=links)

    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        support, fields, wrong_choices = [], [], []
        for p, k, add in refs:
            if p in derived.get(va, {}):
                dst, options = derived[va][p]
                wrong_choices.extend((p, other) for other in options if other != dst)
            else:
                sites = locations[va][p]
                require(sites and all(u not in jobs for u, q in sites), "disjoint witnesses")
                if k in (22, 23):
                    dst, = {struct.unpack_from("<i", read(u), q)[0]-(add if k == 23 else 0) for u, q in sites}
                    require(dst < 0, "TLS")
                else:
                    dst, = {operand(u, q) for u, q in sites}
                support.append([p, sites])
            fields.append([p, k, None, dst, add])
        witness = dict(start=va, support=support)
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
