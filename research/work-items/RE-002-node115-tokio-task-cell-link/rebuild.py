"""Reconstruct Tokio task cell creation and core methods from archived compiler sections."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_IMM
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
            require(image[p-3:p].hex() == "4c8b25", "GOTTPOFF r12")
            image[p-3:p] = bytes.fromhex("49c7c4")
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
        require(all(k in (2, 4, 9, 22) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["source_symbol"]

    jobs = {r["start"]: job(i) for i, r in enumerate(rows) if r["crate"] == "tokio"
            and "7runtime4task4core" in r["source_symbol"]}
    create, poll, stage = jobs
    require([len(j[1]) for j in jobs.values()] == [273, 386, 249], "cohort")

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def calls(u):
        require(u not in jobs, "disjoint dispatch witness")
        return [i.operands[0].imm for i in decoder.disasm(read(u), u)
                if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM]

    caller = 0x15e6260
    require(operand(caller, 59) == create, "cell caller")
    scheduler = operand(caller, 159)
    tables = {}
    for p, thunk in sorted(dynamic.items()):
        if thunk not in frames or frames[thunk][0]-thunk != 5 or read(thunk)[0] != 0xe9:
            continue
        h = operand(thunk, 1)
        if h not in frames or h in jobs or not 900 < frames[h][0]-h < 1100:
            continue
        targets = calls(h)
        if poll not in targets or targets.count(stage) != 5:
            continue
        schedule, dealloc = dynamic[p+8], dynamic[p+16]
        tables[p] = dict(thunk=thunk, harness=h, schedule=schedule, dealloc=dealloc,
                         matches=scheduler in calls(schedule))
    primary, = [p for p, t in tables.items() if t["matches"]]
    alternate, = [p for p, t in tables.items() if not t["matches"]]

    # The two local cleanup bodies each call the same payload destructor twice.
    guards = {}
    for u, (end, _) in sorted(frames.items()):
        if end-u != 183:
            continue
        raw = read(u)
        if raw[31] != 0xe8 or raw[102] != 0xe8:
            continue
        drop = operand(u, 32)
        if drop == operand(u, 103) and drop in frames and frames[drop][0]-drop == 180:
            guards[u] = dict(drop=drop, scheduler_slot=operand(u, 23))
    require(len(guards) == 2, "cleanup pair")
    for t in tables.values():
        slot = operand(t["dealloc"], 23)
        t["guard"], = [u for u, g in guards.items() if g["scheduler_slot"] == slot]
    proof = dict(caller=caller, scheduler=scheduler, tables=tables, guards=guards)
    peers = (0x15fe100, 0x15fe7f0)

    def common(q):
        return [[u, q] for u in peers]

    def constructors(a, b):
        return [[0x15fc070, a], [0x15fc340, b]]

    tls = common(34)
    destructor = [[u, q] for u in guards for q in (32, 103)]
    locations = {create: {144: constructors(241, 241), 242: constructors(297, 303),
                          263: constructors(323, 329), 269: constructors(329, 335)},
                 poll: {27: tls, 68: common(74), 75: common(81), 86: common(92), 93: common(99),
                        108: common(117), 182: common(218), 191: common(227), 255: destructor,
                        290: common(99), 299: common(117), 348: common(260), 356: common(274),
                        368: common(260), 376: common(268), 382: common(274)},
                 stage: {24: tls, 65: common(99), 74: common(117), 109: destructor,
                         151: common(218), 160: common(227), 199: destructor, 231: common(260),
                         239: common(268), 245: common(274)}}
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        support, fields, wrong_choices = [], [], []
        choices = {67: primary, 255: tables[primary]["guard"]} if va == create else {}
        if va == create:
            wrong_choices = [(67, alternate), (255, tables[alternate]["guard"])]
        for p, k, add in refs:
            if p in choices:
                dst = choices[p]
            else:
                sites = locations[va][p]
                if k == 22:
                    dst, = {struct.unpack_from("<i", read(u), q)[0] for u, q in sites}
                    require(dst < 0 and all(u not in jobs for u, q in sites), "TLS")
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
