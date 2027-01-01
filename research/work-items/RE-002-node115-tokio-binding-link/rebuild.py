"""Recover Tokio current-thread and multi-thread task creation from paired callers."""
from collections import defaultdict
from functools import cache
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
REGISTRY = "f675fbcda6cbadb1e9be5dd024e6d79175cb7189e8df359bb9d87f93352e8165"


PINS = {
    "RE-002-node115-rust-tls-runtime-census/bodies.bin":
        "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    "RE-002-node115-rust-tls-runtime-census/census.json":
        "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
    "RE-002-node115-rust-vendor-wave6-census/bodies.bin":
        "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f",
    "RE-002-node115-rust-vendor-wave6-census/census.json":
        "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
    "RE-002-node115-wave20-vendored-deps-census/bodies.bin":
        "e4d4dc2bc70dd47cc01283f32ac684519a072aa4beafbde343725d65b01dda0e",
    "RE-002-node115-wave20-vendored-deps-census/windows.json":
        "9d547a0cecce39ab862f714ae5c1b4f3a8974c3b7f6fa48206091e9c6fc6540f",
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


def source(row, files):
    src = row["source"]
    rel = row["relocations"]
    doc = files[rel["path"]]
    for key in rel["pointer"][:-1]:
        doc = doc[key]
    raw = files[src["path"]][src["offset"]:src["offset"]+row["end"]-row["start"]]
    require(rel["pointer"][-1] == "relocations" and doc["source_body_sha256"] == digest(raw)
            and digest(raw) == src["body_sha256"] and src["encoding"] == "binary", "census input")
    sym = doc["source_symbol"] if "source_symbol" in doc else doc["symbol"]
    fields = []
    for f in doc["relocations"]:
        p, k = f["offset"], f.get("kind", f.get("type"))
        require(k in (2, 4, 9, 22) and (f["width"], f["addend"]) == (4, -4)
                and raw[p:p+4] == bytes(4), "compiler relocation")
        fields.append((p, k, f["addend"]))
    return raw, fields, sym


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def anchors(elf, frames, read, rows):
    # The two independent scheduler methods both reference the Arc
    # cleanup pair. Require both chosen slots and the helper identities.
    anchors = []
    for va, fields in ((0x5ce1f50, (105, 122)), (0x5cf78f0, (27, 44))):
        require(rows[va]["target_body_sha256"] == digest(read(va)), "Arc caller")
        anchors.append([pc(read(va), va, p) for p in fields])
    require(anchors[0] == anchors[1] and len(set(anchors[0])) == 2, "Arc slots")
    slots = anchors[0]
    ptr = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    for slot in slots:
        target = ptr[slot]
        require("9drop_slow" in rows[target]["label"] and rows[target]["target_body_sha256"] ==
                digest(read(target)), "Arc helper")
    tables = []
    for schedule in (0x15e5eb0, 0x15e5ed0):
        group = sorted(a-8 for a, dest in ptr.items() if dest == schedule
                       and all(ptr.get(a-8+j*8) in frames for j in range(7)))
        require(len(group) == 17, "scheduler tables")
        tables.append(group)
    current = sorted(v for v in frames if 0x15e6140 <= v < 0x15e7460)
    cells = sorted(v for v in frames if 0x15fc070 <= v < 0x15fd8b0)
    workers = sorted(v for v in frames if 0x1600a80 <= v <= 0x1603340)
    require(len(current) == len(cells) == len(workers) == 17, "task families")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    @cache
    def decode(v):
        code = read(v)
        shape = bytearray(code)
        direct, loads, indirect = [], [], []
        size = 0
        for ins in decoder.disasm(code, v):
            size += ins.size
            p = ins.address-v
            if (ins.mnemonic.startswith("j") or ins.mnemonic == "call") and ins.operands[0].type == X86_OP_IMM:
                dest = ins.operands[0].imm
                if not v <= dest < v+len(code):
                    q = p+ins.imm_offset
                    shape[q:q+ins.imm_size] = bytes(ins.imm_size)
                    direct.append([q, dest])
            elif any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands):
                dest = ins.address+ins.size+ins.disp
                q = p+ins.disp_offset
                shape[q:q+ins.disp_size] = bytes(ins.disp_size)
                if ins.mnemonic == "lea":
                    loads.append([q, dest])
                elif ins.mnemonic in ("call", "jmp"):
                    indirect.append([q, dest])
        require(size == len(code), "complete disassembly")
        return dict(start=v, length=len(code), sha256=digest(code), shape=digest(shape),
                    calls=direct, loads=loads, indirect=indirect)

    arms = {}
    for v in sorted(x for x in frames if 0x15c8880 <= x < 0x15cb100):
        calls = decode(v)["calls"]
        left = [[p, x] for p, x in calls if x in current]
        right = [[p, x] for p, x in calls if x in workers]
        if not left and not right:
            continue
        (p, thread), = left
        (q, worker), = right
        (pos, cell), = [(i, x) for i, x in decode(thread)["calls"] if x in cells]
        arm = [v, p, thread, pos, cell, q, worker]
        arms[cell] = arms[worker] = arm
    require(set(arms) == set(cells+workers), "paired caller coverage")
    by_size = defaultdict(list)
    for v, (end, _) in frames.items():
        if v not in arms:
            by_size[end-v].append(v)
    return dict(slots=slots, methods=[ptr[x] for x in slots], tables=tables, cells=cells,
                workers=workers, arms=sorted({tuple(a) for a in arms.values()})), decode, by_size, ptr


def predict(va, jobs, read, proof, decode, by_size, ptr):
    _, raw, refs, _ = jobs[va]
    left = va in proof["cells"]
    siblings = set(proof["cells"] if left else proof["workers"])-{va}
    pool = set(proof["tables"][0 if left else 1])
    used = []
    for v in sorted(siblings):
        (p, d), = [(p, d) for p, d in decode(v)["loads"] if d in pool]
        used.append([v, p, d])
    require(len(used) == len({x for _, _, x in used}) == 16, "table coverage")
    table, = pool-{x for _, _, x in used}
    arm, = [r for r in proof["arms"] if va in (r[4], r[6])]
    peer = arm[6] if left else arm[4]
    alt = set(proof["tables"][1 if left else 0])
    (off, other), = [(p, d) for p, d in decode(peer)["loads"] if d in alt]
    def callback(at):
        v = ptr[at+24]
        return pc(read(v), v, 1) if len(read(v)) == 5 and read(v)[0] == 0xe9 else v

    require(callback(table) == callback(other), "paired output callback")
    (q, release), = [(p, d) for p, d in decode(peer)["calls"] if p == len(read(peer))-18]
    witness = decode(release)
    opposite, = [(p, x) for p, x in witness["indirect"] if x in proof["slots"]]
    remaining, = set(proof["slots"])-{opposite[1]}
    expected = [[p, remaining if p == opposite[0] else d] for p, d in witness["indirect"]]
    candidates = [decode(v) for v in by_size[witness["length"]] if v != release]
    cleanup, = [r for r in candidates if r["shape"] == witness["shape"] and
                r["calls"] == witness["calls"] and r["indirect"] == expected and r["loads"] == witness["loads"]]
    fields, support = [], []
    profile = [k for _, k, _ in refs]
    peers = [(v, fs) for v, (_, _, fs, _) in sorted(jobs.items()) if v != va and
             [k for _, k, _ in fs] == profile]
    key = next(p for p, k, _ in refs if k == 2)
    for j, (p, k, add) in enumerate(refs):
        if p == key:
            dst = table
        elif p == len(raw)-18:
            require(k == 4, "cleanup call")
            dst = cleanup["start"]
        else:
            donors = [(v, fs[j][0]) for v, fs in peers]
            dst, = {pc(read(v), v, pos) for v, pos in donors}
            support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, key=key, used=used, peer=peer, table=table, paired=[off, other],
                        common=callback(table), site=q, original=witness, predicted=cleanup, support=support)


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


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
        if not (0x15fc070 <= v < 0x15fd8b0 or 0x1600a80 <= v <= 0x1603340):
            continue
        if r["source"]["path"] not in files:
            continue
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            continue
        raw, refs, name = source(r, files)
        require(r["end"] == frames[v][0] == v+len(raw) and ("3new" in name or "bind_new_task" in name), "FDE")
        jobs[v] = r, raw, refs, name
    require(len(jobs) == expected, "binding methods")
    proof, decode, by_size, ptr = anchors(elf, frames, read, rows)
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
