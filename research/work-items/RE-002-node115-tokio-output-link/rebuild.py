"""Resolve Tokio try_read_output from sibling task callbacks in Linux node #115."""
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
from capstone.x86_const import X86_OP_IMM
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
    "RE-002-node115-rust-vendor-wave5-census/bodies.bin":
        "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    "RE-002-node115-rust-vendor-wave5-census/census.json":
        "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
    "RE-002-node115-thinlto-wave2-census/bodies.bin":
        "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf",
    "RE-002-node115-thinlto-wave2-census/census.json":
        "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc",
    "RE-002-node115-wave20-vendored-deps-census/bodies.bin":
        "e4d4dc2bc70dd47cc01283f32ac684519a072aa4beafbde343725d65b01dda0e",
    "RE-002-node115-wave20-vendored-deps-census/windows.json":
        "9d547a0cecce39ab862f714ae5c1b4f3a8974c3b7f6fa48206091e9c6fc6540f",
    "RE-002-node115-zforks-wave3-byte-matches/bodies.bin":
        "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88",
    "RE-002-node115-zforks-wave3-byte-matches/records.json":
        "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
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
        require(k in (2, 4, 9) and (f["width"], f["addend"]) == (4, -4)
                and raw[p:p+4] == bytes(4), "compiler relocation")
        fields.append((p, k, f["addend"]))
    return raw, fields, sym


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


def anchors(data, elf, frames, read, rows, jobs):
    # Anonymous string copies and panic locations are both ordered by
    # their output section addresses. Keep all six unused choices per site.
    anchor = 0x5cdb4c0
    require(digest(read(anchor)) == rows[anchor]["target_body_sha256"] == rows[anchor]["source"]["body_sha256"],
            "previous harness proof")
    text = elf.get_section_by_name(".rodata")
    msg = b"JoinHandle polled after completion"
    paths = b"/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/task/core.rs"
    messages = [text["sh_addr"]+m.start() for m in re.finditer(re.escape(msg), text.data())]
    files = {text["sh_addr"]+m.start() for m in re.finditer(re.escape(paths), text.data())}
    sec = elf.get_section_by_name(".data.rel.ro")
    block = sec.data()
    pointers = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    sites = []
    for addr, target in pointers.items():
        i = addr-sec["sh_addr"]
        if target in files and i >= 0 and block[i+8:i+24] == struct.pack("<QII", len(paths), 427, 22):
            sites.append(addr)
    sites.sort()
    require(len(sites) == len(messages) == 7 and
            [pc(read(anchor), anchor, p) for p in (218, 225)] == [messages[-1], sites[-1]], "location sets")
    # Separate runs at the six largest adjacent address gaps.
    starts = sorted([*jobs, anchor])
    breaks = sorted((b-a, b) for a, b in zip(starts, starts[1:]))[-6:]
    bounds = sorted([starts[0], *(b for _, b in breaks)])
    require(bounds[-1] == anchor, "harness bound")

    plt = elf.get_section_by_name(".plt")
    imports = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(imports["sh_link"])
    slot, = [r["r_offset"] for r in imports.iter_relocations()
             if syms.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    unwind, = [plt["sh_addr"]+i for i in range(0, plt["sh_size"], 16)
               if plt.data()[i:i+2] == b"\xff\x25" and pc(plt.data(), plt["sh_addr"], i+2) == slot]
    require({pc(read(anchor), anchor, p) for p in (317, 345)} == {unwind}, "unwind")

    def resolve(va):
        if va in frames and frames[va][0]-va == 5 and read(va)[0] == 0xe9:
            return pc(read(va), va, 1)
        return va

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    @cache
    def branches(va):
        require(va in frames and va not in jobs, "disjoint witness")
        code = read(va)
        out = []
        size = 0
        for ins in decoder.disasm(code, va):
            size += ins.size
            if (ins.mnemonic.startswith("j") or ins.mnemonic == "call") and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                if target in frames and target != va:
                    out.append([ins.address-va, ins.mnemonic, target])
        require(size == len(code), "complete witness decode")
        return out

    def targets(va):
        return [x for _, _, x in branches(resolve(va))]

    witnesses = defaultdict(list)
    offsets = defaultdict(set)
    for addr, v in sorted(pointers.items()):
        dest = resolve(v)
        if dest not in jobs:
            continue
        methods = [pointers.get(addr-24+8*i) for i in range(7)]
        require(all(x in frames for x in methods), "task table")
        abort = resolve(methods[5])
        join = resolve(methods[4])
        drop, = targets(abort)
        raw, state, trailer = targets(drop)
        witness = dict(table=addr-24, methods=methods, abort=abort, join=join, drop=drop,
                       raw=raw, state=state, trailer=trailer)
        if raw != state:
            harness = [x for x in targets(join) if x != drop][0]
            first, second = targets(harness)[:2]
            jumps = [i for i, op, x in branches(second) if op == "jmp" and x == first]
            if jumps:
                q, = jumps
                offsets[frames[state][0]-state].add(q)
            witness.update(harness=harness, pair=[first, second], jumps=jumps)
        witnesses[dest].append(witness)

    require(set(witnesses) == set(jobs), "callback coverage")
    layouts = {n: next(iter(q)) for n, q in sorted(offsets.items()) if len(q) == 1}
    require(len(layouts) == len(offsets), "unique branch layouts")
    matching = defaultdict(list)
    for v, (end, _) in frames.items():
        if end-v not in layouts:
            continue
        for i, op, x in branches(v):
            if op == "jmp":
                matching[end-v, x].append([v, i])
    for va, entries in witnesses.items():
        for w in entries:
            raw, state = w["raw"], w["state"]
            if raw == state:
                w["output"] = raw
                w["candidates"] = []
            else:
                n = frames[state][0]-state
                matches = sorted(matching[n, raw])
                chosen, = [v for v, i in matches if i == layouts[n]]
                w.update(output=chosen, candidates=matches)
        require(len({w["output"] for w in entries}) == 1, "stage agreement")
    return dict(anchor=anchor, messages=messages, locations=sites, bounds=bounds, slot=slot,
                unwind=unwind, layouts=sorted(layouts.items()), callbacks=dict(sorted(witnesses.items())))


def predict(va, jobs, proof, read):
    refs = jobs[va][2]
    peers = sorted(v for v, (_, _, fs, _) in jobs.items() if v != va and
                   [k for _, k, _ in fs] == [k for _, k, _ in refs])
    require(peers, "peer profile")
    group = max(j for j, v in enumerate(proof["bounds"]) if v <= va)
    entries = proof["callbacks"][va]
    calls = [p for p, k, _ in refs if k == 4]
    require(len(calls) in (3, 4) and calls[-2] == len(jobs[va][1])-18, "direct fields")
    data = [p for p, k, _ in refs if k == 2]
    require(len(data) == 2, "panic data")
    fields, rejected = [], []
    for j, (p, k, add) in enumerate(refs):
        if k == 9:
            dst, = {pc(read(v), v, jobs[v][2][j][0]) for v in peers}
        elif k == 2:
            options = proof["messages"] if p == data[0] else proof["locations"]
            dst = options[group]
            rejected.extend([p, x] for x in options if x != dst)
        elif p == calls[-2]:
            dst = entries[0]["output"]
            more = {u for w in entries for u, _ in w["candidates"]}-{dst}
            rejected.extend([p, x] for x in sorted(more))
        elif p in (calls[-1], calls[-3]):
            dst = proof["unwind"]
        else:
            dst, = {w["raw"] for w in entries}
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, peers=peers, group=group, rejected=rejected)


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

    files = {}
    for path, sha in PINS.items():
        name = "research/work-items/"+path
        body = checked(args.input_root/name, sha)
        files[name] = json.loads(body) if path.endswith(".json") else body
    ledger = json.loads(checked(args.input_root/"research/byte-windows.json", REGISTRY))
    rows = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    jobs = {}
    for v, r in rows.items():
        if "try_read_output" not in r["label"] or "tokio" not in r["label"]:
            continue
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            continue
        raw, refs, name = source(r, files)
        require(r["end"] == frames[v][0] == v+len(raw) and "try_read_output" in name, "FDE")
        jobs[v] = r, raw, refs, name
    require(len(jobs) == 42, "output methods")
    proof = anchors(data, elf, frames, read, rows, jobs)
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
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
        for key, other in witness["rejected"]:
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
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=PINS, proof=proof,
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
