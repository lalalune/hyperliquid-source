"""Reconstruct seven Rayon joins from archived compiler sections."""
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

    jobs = {r["start"]: job(i) for i, r in enumerate(rows) if 132 <= i <= 134 or 150 <= i <= 153}

    def operand(u, q):
        require(u not in jobs, "measured witness")
        return pc(read(u), u, q)

    def chain(u, *slots):
        for q in slots:
            u = operand(u, q)
        return u

    def discriminant(raw, write, arg):
        require(raw[write:write+4].hex() == "48c74424" and raw[write+5:write+9] == bytes(4), "initial state")
        require(raw[arg:arg+4].hex() == "488d7c24", "drop argument")
        return raw[write+4]-raw[arg+4]

    def drops(lo, hi, prefix):
        return [u for u in frames if lo <= u < hi and u not in jobs and prefix in read(u)[:18]]

    def state_drop(offset, shared):
        candidates = drops(0x3ce0000, 0x3d40000, bytes([0x48, 0x8b, 0x47, offset]))
        matches = []
        for u in candidates:
            buf = read(u)
            for i in range(1, len(buf)-3):
                if buf[i-1] in (0xe8, 0xe9) and operand(u, i) == shared:
                    matches.append([u, i])
        result, = {u for u, q in matches}
        return result, matches

    workers = (0x3b913e0, 0x3b91590, 0x3b91d80, 0x59edd40, 0x59ee3c0, 0x59eeab0, 0x59eef80)
    pool, paths, locations, derived = {}, [], {}, {}
    for u in workers:
        if len(read(u)) == 215:
            v = operand(u, 83)
            wrapper = operand(u, 209)
            outer = chain(wrapper, 168, 160)
            job_slot, call, finish = {1242: (255, 461, 910), 1228: (254, 455, 867),
                                     1345: (263, 471, 911)}[len(read(outer))]
            job_va, caller, helper = [operand(outer, p) for p in (job_slot, call, finish)]
            require(caller not in jobs, "caller")
            back, = (q for q in (434, 442, 445) if operand(caller, q) == u)
            cleanup = operand(wrapper, 482)
            local, first = {219: (30, None), 377: (353, 46), 455: (388, 56)}[len(read(cleanup))]
            unwind = operand(cleanup, local)
            leaf = unwind if first is None else operand(unwind, first)
            offset = discriminant(jobs[v][1], 113, 1173)
            release, matches = state_drop(offset, leaf)
            pool[v] = {255: job_va, 452: caller, 896: helper, 1164: unwind, 1179: release, 1194: unwind}
            paths.append([u, v, [job_slot, call, finish, back, local, first, matches]])
            offsets = [202, None, None, 570, 599, 766, None, 1029, 1041, 1048, 1059, 1081, 1093,
                       1099, 1108, 1114, 1123, 1129, 1145, 1155, 1168, 1176, 1197, None, None, None, 1263, 1269]
            anchor = 0x3b8c650
        else:
            v = chain(u, 158, 120, 112)
            require(chain(u, 181, 140, 113) == v, "paired jobs")
            outer = operand(u, 31)
            require(operand(u, 86) == outer, "worker arms")
            job_slot, call, back = {1275: (261, 1011, 694), 1189: (253, 928, 637)}[len(read(outer))]
            job_va, caller = [operand(outer, p) for p in (job_slot, call)]
            helper = operand(caller, 72)
            require(operand(outer, back) == u and operand(job_va, 85) == helper, "consumer")
            off = discriminant(jobs[v][1], 87, 919)
            release, = drops(0x5630000, 0x5640000, bytes([0x83, 0x7f, off, 2]))
            pool[v] = {229: job_va, 408: helper, 723: caller, 925: release}
            paths.append([u, v, [job_slot, call, back]])
            offsets = [185, None, None, 463, 487, 614, None, 752, 764, 771, 782, 796, 808, 814, 823,
                       829, 838, 844, 857, 867, 880, 888, 906, None, 933, 939]
            anchor = 0x544a960
        locations[v] = {p: [(anchor, q)] for (p, k, a), q in zip(jobs[v][2], offsets, strict=True) if q}
    require(set(pool) == set(jobs), "coverage")
    for v, targets in pool.items():
        derived[v] = {}
        for p, dest in targets.items():
            options = {x[p] for x in pool.values() if p in x}
            if p == 925:
                options.add(operand(0x544a960, p))
            derived[v][p] = dest, sorted(options)
    proof = dict(workers=paths)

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
