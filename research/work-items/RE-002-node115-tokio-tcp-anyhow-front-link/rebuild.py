"""Reconstruct anyhow front cleanup from archived compiler sections."""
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
BASE = "research/work-items/RE-012-node115-tcp-stream-polls/"
PINS = {
    BASE+"records.json": "e0cecbe78d66f7e00341b4a7846f58a9693cb11a844ee3f4ac5d4d18d1dc67e2",
    BASE+"rebuilt.hex": "fa42e2b38d2a57fe1300595f36099d6488ccaf747082ad7821a1b8498a3a317e",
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
        struct.pack_into("<i", image, p, dst+add-va-p)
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
    table = BASE+"records.json"
    source = BASE+"rebuilt.hex"
    payload = bytes.fromhex(inputs[source].decode())
    doc = json.loads(inputs[table])
    require(doc["target_sha256"] == TARGET, "target")
    rows = doc["records"]

    def compiler(i):
        r = rows[i]
        start, n = r["source_offset"], r["source_size"]
        raw = payload[start:start+n]
        require(len(raw) == n and digest(raw) == r["source_body_sha256"], "compiler image")
        return raw

    def job(i, other):
        r = rows[i]
        donor = rows[other]
        raw = compiler(other)
        require(donor["symbol"] == r["symbol"], "compiler role")
        va = r["start"]
        require(frames[va][0] == r["end"] == va+len(raw), "full extent")
        rel = dict(path=table, pointer=["records", other, "relocations"])
        src = dict(path=source, encoding="hex", offset=donor["source_offset"], body_sha256=digest(raw))
        row = dict(id="node115-tcp-"+format(va, "x"), target_body_sha256=r["target_body_sha256"],
                   source=src, relocations=rel, component="transport",
                   dependency="vendored-crates")
        refs = [(f["offset"], f["kind"], f["addend"]) for f in donor["relocations"]]
        require(all(k in (4, 9) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["symbol"]

    jobs = {rows[i]["start"]: job(i, other) for i, other in [(41, 27), (42, 31)]}

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    def prior(i):
        r = rows[i]
        va = r["start"]
        raw = compiler(i)
        require(len(raw) != r["end"]-va, "prior mismatch")
        src = dict(path=source, offset=r["source_offset"], encoding="hex", body_sha256=digest(raw),
                   length=len(raw))
        return dict(id="node115-tcp-"+format(va, "x"), start=va, end=r["end"],
                    target_length=r["end"]-va, target_body_sha256=r["target_body_sha256"],
                    source=src, evidence=table, pointer=["records", i], status="length mismatch")

    # The 64-byte ErrorImpl drop has disjoint lazy and inner release paths.
    boxed = 0x4e51f40
    release = [[0x5cff6a0, 25], [0x477a8b0, 39]]
    unwind = [[0x4784d00, 269], [boxed, 60]]
    inner = [[boxed, 37], [boxed, 52]]
    front = [[boxed, 18]]
    rejected, accepted = jobs
    proof = dict(priors=[prior(41), prior(42)])
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        if va == rejected:
            support = {18: front, 27: inner, 50: release, 62: inner,
                       70: [[boxed, 66], [0x4784d00, 275]], 89: release, 97: unwind}
        else:
            support = {18: front, 41: release, 60: release, 68: unwind}
        targets = {}
        for p, sites in support.items():
            dst, = {operand(u, q) for u, q in sites}
            targets[p] = dst
        fields = [[p, k, None, targets[p], a] for p, k, a in refs]
        require(set(targets) == {p for p, _, _ in refs}, "complete placements")
        image = apply(raw, va, fields)
        target = read(va)
        require(digest(target) == row["target_body_sha256"], "target digest")
        witness = dict(start=va, support=sorted(support.items()))
        if va == rejected:
            differences = [i for i in range(len(image)) if image[i] != target[i]]
            require(differences == [23, 58], "unexpected negative")
            proof["rejected"] = dict(**row, start=va, fde=frames[va][1], length=len(raw),
                                     fields=fields, witness=witness, image=image.hex(),
                                     sha256=digest(image), differences=differences)
            continue
        wrong_choices = [(18, operand(0x4775240, 18))]
        predictions.append(witness)
        end, fde = frames[va]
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
        info.update(id=row["id"], status="upgrade", prior_sha256=digest(compiler(42)), prior=prior(42))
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
