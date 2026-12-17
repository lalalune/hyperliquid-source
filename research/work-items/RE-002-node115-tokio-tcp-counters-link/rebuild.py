"""Reconstruct TCP counter collection and mutex initialization from archived compiler sections."""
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
        if k == 22:
            relax = {"488b1d": "48c7c3", "48033d": "488dbf"}
            image[p-3:p] = bytes.fromhex(relax[image[p-3:p].hex()])
            struct.pack_into("<i", image, p, dst)
        else:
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

    def job(i):
        r = rows[i]
        raw = compiler(i)
        va = r["start"]
        require(frames[va][0] == r["end"] == va+len(raw), "full extent")
        rel = dict(path=table, pointer=["records", i, "relocations"])
        src = dict(path=source, encoding="hex", offset=r["source_offset"], body_sha256=digest(raw))
        row = dict(id="node115-tcp-"+format(va, "x"), target_body_sha256=r["target_body_sha256"],
                   source=src, relocations=rel, component="transport",
                   dependency="rust-alloc" if i == 6 else "vendored-crates")
        refs = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(all(k in (2, 4, 9, 22) and a in (-4, 12) and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["symbol"]

    jobs = {rows[i]["start"]: job(i) for i in (6, 43, 44)}
    collect, first, second = jobs

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    # Locate the independent traffic calculation from its compiler section.
    helper = compiler(5)
    helpers = []
    for v, (end, _) in frames.items():
        if end-v != len(helper) or v in jobs:
            continue
        shape = bytearray(read(v))
        for f in rows[5]["relocations"]:
            p = f["offset"]
            shape[p:p+4] = bytes(4)
        if shape == helper:
            helpers.append(v)
    speed, = helpers

    # Empty hash table sentinel, three zero words, then the next local text reference.
    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    section = elf.get_section_by_name(".data.rel.ro")
    slide = section["sh_addr"]-section["sh_offset"]
    candidates = []
    for p, sentinel in sorted(dynamic.items()):
        if not section["sh_addr"] <= p < section["sh_addr"]+section["sh_size"]-32:
            continue
        if data[sentinel:sentinel+16] != bytes([255])*16 or data[p+8-slide:p+32-slide] != bytes(24):
            continue
        after = [(j, dynamic[p+j]) for j in range(32, 160, 8) if dynamic.get(p+j) in frames]
        if after:
            j, target = after[0]
            candidates.append([p, sentinel, j, target])
    keys = 0x4784130
    tls = struct.unpack_from("<i", read(keys), 195)[0]
    require(tls < 0 and read(keys)[192:195] == b"\x49\xc7\xc5", "TLS immediate")
    proof = dict(traffic=speed, candidates=candidates, tls=tls, tls_site=[keys, 195])
    error = [[0x477d230, 478], [0x477d6e0, 59], [0x477d970, 738]]
    reserve = [[0x477d230, 335], [0x477d6e0, 545], [0x477d970, 548]]
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        wrong_choices = []
        if va == collect:
            targets = {123: speed, 483: speed}
            support = {267: error, 282: [[0x4781450, 176], [0x4785a10, 184]],
                       563: reserve, 623: error, 653: [[0x5cff6a0, 25], [0x477a8b0, 39]],
                       661: [[0x4784d00, 269], [0x4775240, 60]]}
        else:
            location, _, _, _ = min((r for r in candidates if r[3] > va), key=lambda r: r[3])
            targets = {10: tls, 27: location, 46: location, 78: tls}
            support = {88: [[keys, p] for p in (1137, 1158, 1255, 1276)]}
            for p in (27, 46):
                wrong_choices.extend((p, d) for d, _, _, _ in candidates if d != location)
        for p, sites in support.items():
            dst, = {operand(u, q) for u, q in sites}
            targets[p] = dst
        fields = [[p, k, None, targets[p], a] for p, k, a in refs]
        require(set(targets) == {p for p, _, _ in refs}, "complete placements")
        witness = dict(start=va, support=sorted(support.items()))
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
