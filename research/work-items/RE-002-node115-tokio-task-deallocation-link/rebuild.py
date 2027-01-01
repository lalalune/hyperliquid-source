"""Reconstruct Tokio task deallocation and abort-handle release from archived compiler sections."""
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
        require(all(k in (2, 4, 9) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["source_symbol"]

    jobs = {r["start"]: job(i) for i, r in enumerate(rows) if r["crate"] == "tokio"
            and any(s in r["source_symbol"] for s in ("3raw7dealloc", "3raw17drop_abort_handle"))}
    dealloc = {u for u, (_, raw, _, _) in jobs.items() if len(raw) == 68}
    abort = {u for u, (_, raw, _, _) in jobs.items() if len(raw) == 128}
    require(len(dealloc) == len(abort) == 18 and len(jobs) == 36, "cohort")

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    peers = [0x2b171b0, 0x2b174b0, 0x2b17630]
    release, = {operand(u, p) for u in peers for p in (69, 116)}
    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def cleanup(u):
        require(u not in jobs, "independent join cleanup")
        calls = []
        for ins in decoder.disasm(read(u), u):
            if ins.mnemonic not in ("call", "jmp"):
                continue
            op = ins.operands[0]
            if ins.mnemonic == "call" and op.type == X86_OP_IMM:
                calls.append([u, ins.address-u+ins.imm_offset])
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and ins.address+ins.size+op.mem.disp == release:
                require(calls, "missing cell release")
                return calls[-1]
        raise ValueError("missing allocator release")

    assoc = {}
    tables = []
    for p, d in sorted(dynamic.items()):
        if d not in dealloc:
            continue
        join, a = dynamic[p+16], dynamic[p+24]
        require(a in abort and join in frames, "dispatch table roles")
        ref = cleanup(join)
        for u in (d, a):
            require(assoc.setdefault(u, ref) == ref, "repeated table disagreement")
        tables.append([p, d, join, a])
    require(set(assoc) == set(jobs), "complete pairing")
    pool = sorted({operand(u, q) for u, q in assoc.values()})
    require(len(pool) == 18 and all(u in frames for u in pool), "distinct cleanup destinations")
    proof = dict(tables=tables, pool=pool, peers=peers)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        labels = (None, 69, 116, 124) if va in dealloc else (None, 69, 76, 83, 94, 116, 124)
        support, fields = [], []
        for (p, k, add), q in zip(refs, labels, strict=True):
            sites = [assoc[va]] if q is None else [[u, q] for u in peers]
            dst, = {operand(u, at) for u, at in sites}
            support.append([p, sites])
            fields.append([p, k, None, dst, add])
        wrong_choices = [(fields[0][0], d) for d in pool if d != fields[0][3]]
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
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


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
