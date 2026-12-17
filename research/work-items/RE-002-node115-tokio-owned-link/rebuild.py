"""Recover Tokio OwnedTasks task binding and inline spawning from paired callers."""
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
    "RE-002-node115-concrete-crates-wave17-census/bodies.bin":
        "ccaeea5160e84c1523a59aef7c8f655d1e40a549b8690da4193f4c4884fb540c",
    "RE-002-node115-concrete-crates-wave17-census/census.json":
        "09ce1577216faf973340848ff1969ed80f149d708b9d63e7ed58b7f9888189a9",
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
    schedules = (0x16bf610, 0x16bf5f0, 0x5a97c60, 0x5a97cb0)
    tables = []
    for i, schedule in enumerate(schedules):
        group = sorted(a-8 for a, dest in ptr.items() if dest == schedule
                       and all(ptr.get(a-8+j*8) in frames for j in range(7)))
        require(len(group) == (8 if i < 2 else 6), "scheduler tables")
        tables.append(group)
    direct = [0x16bc370, 0x16bc580, 0x16bc790, 0x16bca40, 0x16bcda0, 0x16bcfc0, 0x16bd220, 0x16bd480]
    nested = [0x5a5e290, 0x5a64350, 0x5a77000, 0x5a7b2c0, 0x5a82670, 0x5a8fd20]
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

    families = [[], [], [], []]
    arms = []

    def call(v, lo, hi):
        branch, = [(p, x) for p, x in decode(v)["calls"] if lo <= x < hi]
        return branch

    for v in direct+nested:
        if v in direct:
            p, a = call(v, 0x16e3040, 0x16e37c0)
            q, b = call(v, 0x16e9220, 0x16ea300)
            x, left = call(a, 0x16e84a0, 0x16e9220)
            y, right = None, b
            group = 0
        else:
            p, a = call(v, 0x5aa6ca0, 0x5aa7240)
            q, b = call(v, 0x5aa7240, 0x5aa7780)
            x, left = call(a, 0x5964d40, 0x59660c0)
            y, right = call(b, 0x5964d40, 0x59660c0)
            group = 2
        arms.append([v, p, a, x, left, q, b, y, right])
        families[group].append(left)
        families[group+1].append(right)
    require([len(g) for g in families] == [8, 8, 6, 6] and
            len({a for g in families for a in g}) == 28, "independent scheduler families")
    by_size = defaultdict(list)
    for v, (end, _) in frames.items():
        if not any(v in g for g in families):
            by_size[end-v].append(v)
    return dict(slots=slots, methods=[ptr[x] for x in slots], schedules=schedules, tables=tables,
                families=families, arms=arms), decode, by_size, ptr


def predict(va, jobs, read, proof, decode, by_size, ptr):
    _, raw, refs, _ = jobs[va]
    index, = [i for i, group in enumerate(proof["families"]) if va in group]
    siblings = set(proof["families"][index])-{va}
    pool = set(proof["tables"][index])
    used = []
    for v in sorted(siblings):
        (p, d), = [(p, d) for p, d in decode(v)["loads"] if d in pool]
        used.append([v, p, d])
    require(len(used) == len({x for _, _, x in used}) == len(pool)-1, "table coverage")
    table, = pool-{x for _, _, x in used}
    arm, = [r for r in proof["arms"] if va in (r[4], r[8])]
    peer = arm[8] if va == arm[4] else arm[4]
    alt = set(proof["tables"][index ^ 1])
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
    # Some constructors copy the capture through an initial memcpy
    # before the same sequence of allocator, cleanup and panic fields.
    def profile(fs):
        return fs[1:] if fs[0][1] == 9 else fs

    fields, support = [], []
    key = profile(refs)[0][0]
    for p, k, add in refs:
        if p == key:
            require(k == 2, "table field")
            dst = table
        elif p == len(raw)-18:
            require(k == 4, "cleanup call")
            dst = cleanup["start"]
        else:
            donors = []
            if p < key:
                donors = [(v, fs[0][0]) for v, (_, _, fs, _) in sorted(jobs.items())
                          if v != va and fs[0][1] == 9]
            else:
                j = profile(refs).index((p, k, add))
                for v in sorted(siblings & jobs.keys()):
                    fs = profile(jobs[v][2])
                    require([f[1] for f in fs] == [f[1] for f in profile(refs)], "same scheduler profile")
                    donors.append([v, fs[j][0]])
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


def rebuild(args, pins=PINS, expected=19):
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
        if not (0x16e84a0 <= v <= 0x16ea2f0 or 0x5964d40 <= v < 0x59660c0):
            continue
        if r["source"]["path"] not in files:
            continue
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            continue
        raw, refs, name = source(r, files)
        require(r["end"] == frames[v][0] == v+len(raw) and ("4bind" in name or "5spawn" in name), "FDE")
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
