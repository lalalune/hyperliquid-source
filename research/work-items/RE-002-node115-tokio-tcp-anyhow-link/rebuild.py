"""Reconstruct TCP anyhow error placement from archived compiler sections."""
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

    def job(i):
        r = rows[i]
        raw = compiler(i)
        va = r["start"]
        require(frames[va][0] == r["end"] == va+len(raw), "full extent")
        rel = dict(path=table, pointer=["records", i, "relocations"])
        src = dict(path=source, encoding="hex", offset=r["source_offset"], body_sha256=digest(raw))
        row = dict(id="node115-tcp-"+format(va, "x"), target_body_sha256=r["target_body_sha256"],
                   source=src, relocations=rel, component="transport",
                   dependency="vendored-crates")
        refs = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(all(k in (2, 4, 9) and a == -4 and raw[p:p+4] == bytes(4) for p, k, a in refs),
                "unlinked fields")
        return row, raw, refs, r["symbol"]

    families = [(19, 20, 21, 22), (23, 24, 25, 26), (28, 29, 30, 32)]
    indices = list(range(13, 19))+[i for group in families for i in group[:3]]+[27, 31]
    jobs = {rows[i]["start"]: job(i) for i in indices}

    def operand(v, p):
        require(v not in jobs, "measured witness")
        return pc(read(v), v, p)

    def address(i):
        return rows[i]["start"]

    dynamic = {p: a for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8}
    section = elf.get_section_by_name(".data.rel.ro")
    slide = section["sh_addr"]-section["sh_offset"]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    groups = []
    for indices in families:
        anchors = [address(i) for i in indices]
        table_slot, = [p-8 for p, a in dynamic.items() if a == anchors[0]
                       and [dynamic.get(p+n) for n in (8, 16, 32)] == anchors[1:]]
        entries = [dynamic[table_slot+n] for n in range(0, 48, 8)]
        require(all(u in frames for u in entries), "six FDEs")
        candidates = []
        for p, drop in sorted(dynamic.items()):
            if not table_slot-2048 <= p < table_slot or drop not in frames or drop in jobs:
                continue
            if dynamic.get(p+40) != p-32 or dynamic.get(p-32) != drop:
                continue
            size, align = struct.unpack_from("<QQ", data, p+8-slide)
            if align != 8 or size not in (8, 64):
                continue
            candidate = dict(table=p, size=size, drop=drop)
            if size == 8:
                helper = dynamic[p+56]
                require(helper not in jobs and len(read(helper)) == 14, "disjoint type ID")
                candidate.update(helper=helper, type_id=operand(helper, 6))
            else:
                targets = [i.operands[0].imm for i in decoder.disasm(read(drop), drop)
                           if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM]
                candidate.update(calls=targets)
            candidates.append(candidate)
        groups.append(dict(slot=table_slot, entries=entries, candidates=candidates))
    common, = set.intersection(*[{c["type_id"] for c in g["candidates"] if c["size"] == 8}
                                 for g in groups])
    require(data.count(data[common:common+16]) == 1, "unique type ID value")
    for g in groups:
        options = g["candidates"]
        bare, = [c for c in options if c.get("type_id") == common]
        boxed, = [c for c in options if c.get("calls", []).count(bare["drop"]) == 2]
        g.update(bare=bare["table"], boxed=boxed["table"], helper=bare["helper"])
    proof = dict(groups=groups, type_id=common)
    unwind = [[0x4784d00, 269], [0x4775240, 60]]
    panic = [[0x4784d00, 275], [0x4775240, 66]]
    capture = [[0x4775f10, 20], [0x4775bb0, 23]]
    allocate = [[0x4781450, 176], [0x4785a10, 184]]
    failure = [[0x4781450, 852], [0x4785a10, 820]]
    deallocate = [[0x5cff6a0, 25], [0x477a8b0, 39]]
    plans = {}

    def bind(i, slots, support):
        options = []
        target = {}
        for k, (destination, variants) in slots.items():
            require(destination in variants, "role")
            target[k] = destination
            options.extend((k, d) for d in sorted(set(variants)) if d != destination)
        for p, sites in support.items():
            dst, = {operand(u, q) for u, q in sites}
            target[p] = dst
        plans[address(i)] = target, sorted(support.items()), options

    def alternatives(g, key):
        return g[key], [row[key] for row in groups]

    def drops(g, key):
        return dynamic[g[key]], [dynamic[row[key]] for row in groups]

    for j, g in enumerate(groups):
        refs, boxed, downcast, _ = families[j]
        constructors = [address(i) for i in (16, 17, 18)]
        constructor = min(constructors, key=lambda u: abs(u-address(13+j)))
        bind(13+j, {63: (constructor, constructors), 82: drops(g, "bare")},
             {20: capture, 90: unwind, 96: panic})
        bind(16+j, {8: alternatives(g, "slot"), 128: drops(g, "boxed")},
             {54: allocate, 115: failure, 136: unwind, 142: panic})
        bind(refs, {7: alternatives(g, "bare")}, {})
        bind(boxed, {6: alternatives(g, "boxed")}, {})
        bind(downcast, {}, {8: [[t["helper"], 6] for t in groups]})
    require(groups[2]["entries"][::4] == [address(27), address(31)], "drop methods")
    lazy = [[dynamic[groups[2]["boxed"]], 18], [0x4775df0, 153]]
    owned = [[0x477a8b0, 18]]
    bind(27, {}, {18: lazy, 27: owned, 50: deallocate, 62: owned, 70: panic, 89: deallocate, 97: unwind})
    bind(31, {}, {18: lazy, 41: deallocate, 60: deallocate, 68: unwind})

    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        targets, support, wrong_choices = plans[va]
        fields = [[p, k, None, targets[p], a] for p, k, a in refs]
        require(set(targets) == {p for p, _, _ in refs}, "complete placements")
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
