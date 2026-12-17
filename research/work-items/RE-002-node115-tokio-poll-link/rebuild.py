"""Place Tokio Core::poll through task callbacks and separate helper bodies."""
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


BUILDER = "7dd28ce599f74b6fb490a9e545a42139f555c53ff3d72ffc2398327317cca689"
TLS = {"4c8b3d": "49c7c7", "4c8b2d": "49c7c5", "488b2d": "48c7c5", "4c8b25": "49c7c4"}


def anchors(elf, frames, read, rows, jobs):
    builder = HERE.parent/"RE-002-node115-tokio-builder-link/linked-comparison.json"
    previous = json.loads(checked(builder, BUILDER))
    anchor = 0x5cf9600
    r, = [r for r in previous["records"] if r["start"] == anchor]
    require(r["sha256"] == digest(read(anchor)), "TLS anchor")
    tls = struct.unpack_from("<i", read(anchor), 3344)[0]

    def resolve(v):
        if v in frames and frames[v][0]-v == 5 and read(v)[0] == 0xe9:
            return pc(read(v), v, 1)
        return v

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    @cache
    def shape(v):
        # Only disjoint helper selection uses displacement-normalized
        # shapes. The measured methods are compared byte for byte.
        require(v in frames and v not in jobs, "separate witness")
        code = bytearray(read(v))
        direct, indirect = [], []
        size = 0
        for ins in decoder.disasm(code, v):
            size += ins.size
            p = ins.address-v
            branch = ins.mnemonic.startswith("j") or ins.mnemonic == "call"
            if branch and ins.operands[0].type == X86_OP_IMM:
                d = ins.operands[0].imm
                if not v <= d < v+len(code):
                    q = p+ins.imm_offset
                    code[q:q+ins.imm_size] = bytes(ins.imm_size)
                    if d in frames:
                        direct.append([p, ins.mnemonic, d])
            elif any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands):
                if branch:
                    indirect.append(ins.address+ins.size+ins.disp)
                q = p+ins.disp_offset
                code[q:q+ins.disp_size] = bytes(ins.disp_size)
        require(size == len(code), "complete helper decode")
        return dict(va=v, length=size, sha256=digest(read(v)), normalized=digest(code),
                    direct=direct, indirect=indirect)

    def targets(v):
        return [d for p, op, d in shape(resolve(v))["direct"]]

    ptr = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    outputs = {v for v, r in rows.items() if "try_read_output" in r["label"]}
    stages = {v for v, r in rows.items() if "9set_stage" in r["label"]}
    witnesses = defaultdict(list)
    related = set()
    groups = defaultdict(list)
    for addr, v in sorted(ptr.items()):
        if resolve(v) not in outputs:
            continue
        methods = [ptr[addr-24+i*8] for i in range(7)]
        require(all(x in frames for x in methods), "task table")
        poll, join, abort = map(resolve, [methods[0], methods[4], methods[5]])
        for va in set(targets(poll)) & jobs.keys():
            stage, = set(targets(join)) & stages
            drop, = targets(abort)
            raw, state, trailer = targets(drop)
            related.update([poll, join, abort, drop, raw, stage])
            witnesses[va].append(dict(table=addr-24, methods=methods, poll=poll, join=join, abort=abort,
                                      drop=drop, raw=raw, stage=stage))
    for va, entries in sorted(witnesses.items()):
        raw, = {w["raw"] for w in entries}
        groups[shape(raw)["normalized"]].append(va)
    selected = {v: p[1-i] for p in groups.values() if len(p) == 2 for i, v in enumerate(p)}
    require(len(selected) == 14, "paired callbacks")

    by_length = defaultdict(list)
    for v, (end, _) in frames.items():
        if v not in jobs:
            by_length[end-v].append(v)

    @cache
    def indirect(v):
        # A fast prefilter only. Verify qualifying instructions below.
        body = read(v)
        return {pc(body, v, m.start()+2) for m in re.finditer(b"\\xff[\\x15\\x25]", body)
                if m.start()+6 <= len(body)}

    options = {}
    for va, peer in sorted(selected.items()):
        stage, = {w["stage"] for w in witnesses[va]}
        src, code, fields, name = jobs[peer]
        p = next(p for p, k, _ in fields if k == 4)
        donor = pc(read(peer), peer, p)
        h = shape(donor)
        n = h["length"]
        related.add(donor)
        exact = [u for u in by_length[n] if u != donor and shape(u)["normalized"] == h["normalized"]]
        choices = [[u, "shape", []] for u in exact]
        if not any(abs(u-va) < abs(peer-va) for u in exact):
            # Two pairs have different callee layouts in the two codegen
            # regions. Require similar size and indirect targets as well
            # as a shared direct callee shape.
            got = set(h["indirect"])
            direct = {shape(x)["normalized"]: x for x in targets(donor) if x not in jobs}
            for size, addrs in by_length.items():
                if min(size, n)*3 < max(size, n)*2:
                    continue
                for u in addrs:
                    if u == donor or u in exact or len(indirect(u) ^ got) > 1:
                        continue
                    if len(set(shape(u)["indirect"]) ^ got) > 1:
                        continue
                    links = []
                    for x in targets(u):
                        if x in jobs:
                            continue
                        key = shape(x)["normalized"]
                        if key in direct:
                            links.append([x, direct[key]])
                            related.update((x, direct[key]))
                    if links:
                        choices.append([u, "shared callee", links])
        choices.sort(key=lambda item: abs(item[0]-va))
        require(choices and (len(choices) == 1 or abs(va-choices[0][0]) < abs(va-choices[1][0])), "nearest")
        related.update(u for u, _, _ in choices)
        second = stage
        if len(jobs[va][1]) == 390:
            a, b = targets(stage)
            require(a == b, "inlined update")
            second = a
        options[va] = dict(peer=peer, site=p, donor=donor, choices=choices, other=second)
    return dict(anchor=anchor, tls=tls, callbacks={v: witnesses[v] for v in sorted(selected)},
                options=options, helpers=[shape(v) for v in sorted(related)])


def predict(va, jobs, proof, read):
    _, raw, refs, _ = jobs[va]
    options = proof["options"][va]
    calls = [p for p, k, _ in refs if k == 4]
    require(len(calls) == 3, "direct fields")
    profile = [k for _, k, _ in refs]
    peers = sorted(v for v, (_, code, fs, _) in jobs.items() if v != va and
                   [k for _, k, _ in fs] == profile)
    require(peers, "shared profile")
    fields, support = [], []
    locations = [p for p, k, _ in refs if k == 2][:2]
    for j, (p, k, add) in enumerate(refs):
        if k == 22:
            dst = proof["tls"]
        elif p == calls[0]:
            dst = options["choices"][0][0]
        elif p == calls[1]:
            dst = options["other"]
        else:
            donors = [(v, jobs[v][2][j][0]) for v in peers]
            if p in locations:
                donors = [(v, fs[j][0]) for v, (_, _, fs, _) in sorted(jobs.items())
                          if v in proof["options"] and v != va and abs(v-va) < abs(v-options["peer"]) and fs[j][1] == k]
            dst, = {pc(read(v), v, q) for v, q in donors}
            support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, support=support, calls=calls[:2])


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        if k == 22:
            image[p-3:p] = bytes.fromhex(TLS[raw[p-3:p].hex()])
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

    files = {}
    for path, sha in PINS.items():
        name = "research/work-items/"+path
        body = checked(args.input_root/name, sha)
        files[name] = json.loads(body) if path.endswith(".json") else body
    ledger = json.loads(checked(args.input_root/"research/byte-windows.json", REGISTRY))
    rows = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    jobs = {}
    for v, r in rows.items():
        if "Core$LT$T$C$S$GT$4poll" not in r["label"] or "tokio" not in r["label"]:
            continue
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            continue
        raw, refs, name = source(r, files)
        require(r["end"] == frames[v][0] == v+len(raw) and "Core$LT$T$C$S$GT$4poll" in name, "FDE")
        jobs[v] = r, raw, refs, name
    require(len(jobs) == 18, "poll methods")
    proof = anchors(elf, frames, read, rows, jobs)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        if va not in proof["options"]:
            continue
        fields, witness = predict(va, jobs, proof, read)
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
        for a in [proof["options"][va]["donor"], *(u for u, _, _ in proof["options"][va]["choices"][1:])]:
            trial = [r.copy() for r in fields]
            for field in trial:
                if field[0] == witness["calls"][0]:
                    field[3] = a
            wrong = apply(raw, va, trial)
            require(wrong != target, "other destination")
            alternatives.append([va, a, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(source=row["source"], relocations=row["relocations"], symbol=name, fields=fields,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component=row["component"],
                    dependency=row["dependency"], builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        info.update(id=row["id"], status="upgrade", prior_sha256=digest(raw))
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=PINS, proof=proof, builder_sha256=BUILDER,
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
