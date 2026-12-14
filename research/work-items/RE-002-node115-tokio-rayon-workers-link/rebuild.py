"""Reconstruct fifteen Rayon registry workers from archived compiler sections."""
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

    jobs = {r["start"]: job(i) for i, r in enumerate(rows) if 135 <= i <= 142 or 166 <= i <= 172}

    def operand(u, q):
        require(u not in jobs, "measured witness")
        return pc(read(u), u, q)

    consumers = [
        (0x3ebd810, 341), (0x3ebdd10, 445), (0x3ebe630, 520),
        (0x3ebe950, 509), (0x3ec10b0, 422), (0x3ec1350, 434),
        (0x3ec15a0, 514), (0x3ec1b80, 442), (0x5b34d90, 1031),
        (0x5b355d0, 798), (0x5b37760, 798), (0x5b38120, 621),
        (0x5b39440, 1031), (0x5b39ef0, 621), (0x5b3a940, 798),
    ]
    joins = [
        (0x3b86310, 490), (0x3b86810, 452), (0x3b86cd0, 452),
        (0x3b87c20, 452), (0x3b885b0, 421), (0x3b88f90, 421),
        (0x3b897e0, 490), (0x3b8c650, 490), (0x59ddc60, 421),
        (0x59deaf0, 452), (0x59e0c70, 421), (0x59e1120, 452),
        (0x59e1ab0, 452), (0x59e52d0, 421), (0x59e6130, 421),
    ]
    first = [
        (0x3f11600, 144, 156), (0x3f11990, 158, 156), (0x3f11b70, 144, 156),
        (0x3f11d40, 158, 156), (0x3f12810, 129, 126), (0x3f138e0, 144, 156),
        (0x3f13fd0, 129, 126), (0x3f141c0, 158, 156), (0x4f08c10, 158, 150),
        (0x4f09480, 129, 126), (0x4f09840, 129, 126), (0x4f0b0c0, 129, 126),
        (0x4f0c510, 129, 126), (0x4f0c700, 158, 150), (0x4f0cab0, 158, 150),
    ]
    last = [
        (0x3b8ea20, 150, 124), (0x3b8f1a0, 168, 160), (0x3b8f3a0, 168, 160),
        (0x3b8f790, 168, 160), (0x3b8ff70, 168, 160), (0x3b90350, 168, 160),
        (0x3b90930, 168, 160), (0x3b90b30, 150, 124), (0x59e7200, 168, 148),
        (0x59e7420, 168, 148), (0x59e81e0, 150, 124), (0x59e90a0, 150, 124),
        (0x59e97c0, 168, 148), (0x59ea4c0, 150, 124), (0x59eb150, 150, 124),
    ]

    def resolve(wrappers):
        found = {}
        for u, q, p in wrappers:
            other = operand(operand(u, q), p)
            choices = {c for c, q in consumers}
            require(other not in jobs, "join witness")
            body = read(other)
            slot, = (offset for offset in range(1, len(body)-3)
                     if body[offset-1] == 0xe8 and operand(other, offset) in choices)
            consumer = operand(other, slot)
            require(consumer not in found, "duplicate wrapper")
            found[consumer] = (u, other, slot)
        return found

    direct = {operand(u, q): u for u, q in joins}
    left, right = resolve(first), resolve(last)
    require(set(direct) == set(left) == set(right) == {c for c, q in consumers}, "consumer bijections")
    locations, derived, paths = {}, {}, []
    for c, q in consumers:
        v = operand(c, q)
        require(v in jobs and v not in derived, "worker identity")
        l, j, slot = left[c]
        r, peer, other = right[c]
        require((j, slot) == (peer, other), "common join")
        refs = jobs[v][2]
        anchor, root, error = (0x3b914c0, 38, 172) if c < 0x5000000 else (0x59edd40, 40, 150)
        locations[v] = {refs[0][0]: [(0x3b914c0, 15)], refs[1][0]: [(anchor, root)], refs[3][0]: [(anchor, error)]}
        derived[v] = {refs[2][0]: (direct[c], sorted(direct.values())),
                      refs[4][0]: (l, sorted(w[0] for w in first)),
                      refs[5][0]: (r, sorted(w[0] for w in last))}
        paths.append([v, j, slot, c])
    proof = dict(consumers=consumers, joins=joins, left=first, right=last, paths=paths)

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
