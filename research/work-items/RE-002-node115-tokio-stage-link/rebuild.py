"""Place Tokio Core::set_stage through task callbacks and separate helper bodies."""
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
    "RE-002-node115-rust-vendor-wave5-census/bodies.bin":
        "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    "RE-002-node115-rust-vendor-wave5-census/census.json":
        "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
    "RE-002-node115-rust-vendor-wave6-census/bodies.bin":
        "e20e8d7cc8dec390943876cd14f34ab8a83faa695f975d0e18b27e6de4a3442f",
    "RE-002-node115-rust-vendor-wave6-census/census.json":
        "ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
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
TLS = {"4c8b2d": "49c7c5", "488b2d": "48c7c5", "4c8b25": "49c7c4"}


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
    witnesses = defaultdict(list)
    related = set()
    for addr, v in sorted(ptr.items()):
        if resolve(v) not in outputs:
            continue
        methods = [ptr[addr-24+i*8] for i in range(7)]
        require(all(x in frames for x in methods), "task table")
        join, abort = map(resolve, methods[4:6])
        for va in set(targets(join)) & jobs.keys():
            drop, = targets(abort)
            raw, state, trailer = targets(drop)
            related.update([join, abort, drop, raw, state])
            witnesses[va].append(dict(table=addr-24, methods=methods, join=join, abort=abort,
                                      drop=drop, raw=raw, state=state, trailer=trailer))
    require(set(witnesses) == set(jobs), "join coverage")

    # Record all same-size Stage tail jumps, including alternative
    # layouts. The short layout can grow from 42 to 47 bytes.
    layouts = {169: 111, 175: 117, 47: 15}
    pairs = defaultdict(list)
    for v, (end, _) in frames.items():
        n = end-v
        if n not in layouts:
            continue
        jumps = [(p, d) for p, op, d in shape(v)["direct"] if op == "jmp"]
        if len(jumps) == 1 and jumps[0][0] == layouts[n] and jumps[0][1] not in jobs:
            pairs[n].append([jumps[0][1], v])
    # A small variant uses the same cleanup twice. The paired Cell
    # drops have both fields directed to one helper, unlike the other
    # split cleanup families.
    repeated = defaultdict(list)
    for v, row in sorted(rows.items()):
        if "task..core..Cell" not in row["label"] or "drop_in_place" not in row["label"]:
            continue
        if row["end"]-v != 204:
            continue
        refs = targets(v)
        if len(refs) == 3 and refs[0] == refs[1]:
            repeated[refs[0]].append(v)
            related.add(v)

    options = {}
    for va, entries in sorted(witnesses.items()):
        raw, = {w["raw"] for w in entries}
        state, = {w["state"] for w in entries}
        n = frames[state][0]-state
        if n == 42:
            n = 47
        choices = []
        if len(jobs[va][1]) == 247:
            choices = [[v, v, "paired"] for v, methods in repeated.items() if len(methods) == 2]
        else:
            for payload, cleanup in pairs[n]:
                a, b = shape(raw), shape(payload)
                if a["normalized"] == b["normalized"]:
                    kind = "shape"
                elif set(a["indirect"]) == set(b["indirect"]) and set(targets(raw)) & set(targets(payload)):
                    kind = "shared callees"
                else:
                    continue
                choices.append([payload, cleanup, kind])
        choices.sort(key=lambda r: (abs(va-r[1]), r[1]))
        require(choices and (len(choices) == 1 or abs(va-choices[0][1]) < abs(va-choices[1][1])), "unique nearest")
        options[va] = choices
        for a, b, _ in choices:
            related.update([a, b])
    return (dict(anchor=anchor, tls=tls, layouts=sorted(layouts.items()), repeated=dict(sorted(repeated.items())),
                 callbacks=dict(sorted(witnesses.items())), options=options,
                 helpers=[shape(v) for v in sorted(related)]))


def predict(va, jobs, proof, read):
    _, raw, refs, _ = jobs[va]
    peers = sorted(v for v, (_, code, fs, _) in jobs.items() if v != va and
                   [k for _, k, _ in fs] == [k for _, k, _ in refs])
    require(peers, "peer profile")
    calls = [p for p, k, _ in refs if k == 4]
    require(len(calls) == 3, "cleanup and unwind fields")
    fields = []
    edges = proof["options"][va][0]
    support = []
    for j, (p, k, add) in enumerate(refs):
        if k == 22:
            dst = proof["tls"]
        elif k == 4 and p in calls[:2]:
            dst = edges[calls.index(p)]
        else:
            donors = [(v, jobs[v][2][j][0]) for v in peers]
            if k == 9:
                donors = [(v, q) for v, q in donors if jobs[v][1][q-8:q].hex() != "4c89ff4889deff15"]
            if k == 9 and raw[p-8:p].hex() == "4c89ff4889deff15":
                donors = [(v, q) for v, (_, code, fs, _) in sorted(jobs.items()) if v != va
                          for q, kind, _ in fs if kind == 9 and code[q-8:q] == raw[p-8:p]]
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
        if "set_stage" not in r["label"] or "tokio" not in r["label"]:
            continue
        if r["target_body_sha256"] == r["source"]["body_sha256"]:
            continue
        raw, refs, name = source(r, files)
        require(r["end"] == frames[v][0] == v+len(raw) and "set_stage" in name, "FDE")
        jobs[v] = r, raw, refs, name
    require(len(jobs) == 28, "stage methods")
    proof = anchors(elf, frames, read, rows, jobs)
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
        for a, b, kind in proof["options"][va][1:]:
            trial = [r.copy() for r in fields]
            for field in trial:
                if field[0] in witness["calls"]:
                    field[3] = [a, b][witness["calls"].index(field[0])]
            wrong = apply(raw, va, trial)
            require(wrong != target, "other destination")
            alternatives.append([va, a, b, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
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
