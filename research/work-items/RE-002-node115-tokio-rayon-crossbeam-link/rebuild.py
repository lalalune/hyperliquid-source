"""Reconstruct Rayon folder completions and Crossbeam cleanup from archived compiler sections."""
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

    jobs = {r["start"]: job(i) for i, r in enumerate(rows)
            if r["crate"] in ("rayon", "crossbeam-deque", "crossbeam-epoch")}
    require(len(jobs) == 7, "cohort")

    def operand(u, q):
        require(u not in jobs, "measured witness")
        return pc(read(u), u, q)

    deque, handle = rows[147]["start"], rows[148]["start"]
    left, right, grow = 0x432c0c0, 0x432c2b0, 0x4e2cdf0
    begin, end = operand(right, 184), operand(right, 387)
    outer = operand(grow, 1001)
    inner = operand(0x4e390e0, 65)
    front, = [u for u, (stop, _) in frames.items() if stop-u == 189 and u not in jobs
              and operand(u, 42) == begin and operand(u, 145) == end and operand(u, 179) == inner]
    release, = [u for u, (stop, _) in frames.items() if stop-u == 57 and u not in jobs
                and operand(u, 47) == inner and operand(u, 39) == operand(grow, 964)]
    middle = inner+24
    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    require(outer == middle+24 and dynamic[inner] == dynamic[middle] == dynamic[outer], "Location run")
    path = dynamic[inner]
    n, line, column = struct.unpack_from("<QII", data, middle-8192+8)
    require(data[path:path+n].endswith(b"crossbeam-epoch/src/internal.rs") and (line, column) == (398, 57),
            "epoch assertion")
    proof = dict(front=front, release=release, locations=[inner, middle, outer])
    derived = {deque: {294: (front, [operand(left, 296)])},
               handle: {147: (front, [operand(right, 149)]), 459: (release, [operand(right, 461)]),
                        343: (middle, [inner, outer]), 397: (middle, [inner, outer])}}

    def pair(a, b):
        return [[left, a], [right, b]]

    def both(a, b):
        return [[grow, a], [front, b]]

    initial = pair(25, 7)
    later = pair(289, 142)
    shared = [[front, 37], [front, 140]]
    alloc = both(964, 103)
    panic = both(979, 185)
    finish = [[grow, 1018]]
    unwind = [[grow, 1026], [right, 494]]
    cleanup = [[grow, 1032], [right, 500]]
    locations = {
        deque: {25: initial, 71: [[grow, 313]], 289: later, 309: shared, 320: shared, 325: pair(327, 184),
                377: alloc, 391: alloc, 403: [[grow, 973], [0x4e2cc90, 333]], 409: panic,
                418: [[grow, 1001], [operand(grow, 1018), 61]], 424: panic, 431: shared,
                436: pair(438, 387), 445: [[front, 179], [release, 47]], 451: panic,
                462: finish, 470: unwind, 476: cleanup},
        handle: {7: initial, 142: later, 162: shared, 177: shared, 182: pair(327, 184), 331: alloc,
                 349: [[right, 351], [right, 405]], 368: [[right, 370], [right, 424]], 380: shared,
                 385: pair(438, 387), 403: [[right, 351], [right, 405]], 422: [[right, 370], [right, 424]],
                 434: [[front, 179], [release, 47]], 440: panic, 451: finish, 467: cleanup,
                 473: cleanup, 484: finish, 492: unwind, 498: cleanup},
    }
    free = [[0x35c3a40, 158], [0x35c3a40, 217], [grow, 832]]
    for i in (77, 146, 149):
        locations[rows[i]["start"]] = {28: free, 45: free}
    for i in (118, 119):
        locations[rows[i]["start"]] = {
            53: [[0x35c3a40, 53], [grow, 121]], 158: free, 189: [[0x35c3a40, 189], [grow, 953]],
            217: free, 225: [[0x35c6bb0, 1150], [0x35cb150, 1121]], 233: unwind, 239: cleanup,
        }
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
