"""Place Tokio MPSC queue and oneshot sender methods from independent peers."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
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
    "RE-002-node115-rust-tls-runtime-census/bodies.bin":
        "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    "RE-002-node115-rust-tls-runtime-census/census.json":
        "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
    "RE-002-node115-rust-vendor-wave7-census/bodies.bin":
        "4c7fae17a7c5c7169fe90c8ebc067c687648b94776d6043b66a12facd237edd9",
    "RE-002-node115-rust-vendor-wave7-census/census.json":
        "d6cad30da2061f2b50143d921e61de5daa906fd22b2ca37d76c6ef09da7409cf",
}
BUILDER = "7dd28ce599f74b6fb490a9e545a42139f555c53ff3d72ffc2398327317cca689"
GROUPS = {
    "11Tx$LT$T$GT$10find_block": [0x2ccf910, 0x2ccfc90, 0x2cd01d0],
    "11Tx$LT$T$GT$5close": [0x581c180, 0x581c340, 0x581c500],
    "11Rx$LT$T$GT$3pop": [0x14e2430, 0x16f6810, 0x581a100],
    "15Sender$LT$T$GT$11poll_closed": [0x15fb550, 0x15fb750],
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


def anchors(elf, read):
    prior = HERE.parent/"RE-002-node115-tokio-builder-link/linked-comparison.json"
    proof = json.loads(checked(prior, BUILDER))
    anchor = 0x5cf9600
    row, = [r for r in proof["records"] if r["start"] == anchor]
    require(digest(read(anchor)) == row["sha256"], "builder anchor")
    tls = struct.unpack_from("<i", read(anchor), 3344)[0]
    ptr = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    pools = {}
    for label, suffix, line, column in (
        ("block", b"/tokio/src/sync/mpsc/block.rs", 361, 36),
        ("list", b"/tokio/src/sync/mpsc/list.rs", 416, 45),
    ):
        where = []
        for t, addr in ptr.items():
            if not 0x63f0000 <= t < 0x64d0000 or not 0x400000 <= addr < 0x500000:
                continue
            pos = next(elf.address_offsets(t))
            n, i, j = struct.unpack_from("<QII", elf.stream.getbuffer(), pos+8)
            if not (i == line and j == column and len(suffix) <= n <= 256):
                continue
            off = next(elf.address_offsets(addr))
            if bytes(elf.stream.getbuffer()[off:off+n]).endswith(suffix):
                where.append(t)
        require(len(where) == 5, "five location records")
        pools[label] = sorted(where)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    callers = []
    for v in (0x14e2080, 0x16f6460, 0x2ccf750, 0x2e99c00, 0x581a2d0):
        ins, = [i for i in decoder.disasm(read(v), v) if i.mnemonic == "lea"
                and i.operands[1].type == X86_OP_MEM and i.operands[1].mem.base == X86_REG_RIP
                and i.address+i.size+i.disp in pools["block"]]
        callers.append([v, ins.address-v+ins.disp_offset, ins.address+ins.size+ins.disp])
    require([d for _, _, d in callers] == pools["block"], "block anchor order")
    return dict(tls=tls, anchor=anchor, pools=pools, callers=callers)


def roles(group, fs):
    kinds = [k for p, k, add in fs]
    if "Rx" in group:
        require(kinds in ([9, 9, 2, 9], [9, 2, 9]), "receiver profile")
        return [0, 2, 3] if len(fs) == 3 else list(range(4))
    return list(range(len(fs)))


def predict(va, jobs, read, proof, groups):
    _, raw, refs, name = jobs[va]
    group, = [g for g in groups if va in groups[g]]
    peers = sorted(set(groups[group])-{va})
    expected = roles(group, refs)
    support, fields = [], []
    index = min(range(5), key=lambda i: abs(proof["callers"][i][0]-va))
    choices = []
    for (p, k, add), role in zip(refs, expected, strict=True):
        if k == 22:
            dst = proof["tls"]
        elif k == 2 and "Sender" not in group:
            label = "list" if "Rx" in group else "block"
            pool = proof["pools"][label]
            dst = pool[index]
            choices = [(p, d) for d in pool if d != dst]
        else:
            donors = []
            for v in peers:
                fs = jobs[v][2]
                keys = roles(group, fs)
                if role not in keys:
                    continue
                q, kind, _ = fs[keys.index(role)]
                require(kind == k, "profile")
                donors.append((v, q))
            dst, = {pc(read(u), u, q) for u, q in donors}
            support.append([p, donors])
        fields.append([p, k, None, dst, add])
    return fields, dict(start=va, group=group, support=support, index=index), choices


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        if k == 22:
            require(raw[p-3:p] == bytes.fromhex("4c8b35"), "GOTTPOFF load")
            image[p-3:p] = bytes.fromhex("49c7c6")
            struct.pack_into("<i", image, p, dst)
        else:
            struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def rebuild(args, pins=PINS, groups=GROUPS):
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
    proof = anchors(elf, read)
    for name, values in groups.items():
        for v in values:
            r = rows[v]
            raw, refs, sym = source(r, files)
            require(name in sym and r["end"] == frames[v][0] == v+len(raw), "census method")
            jobs[v] = r, raw, refs, sym
    require(not {v for v, _, _ in proof["callers"]}.intersection(jobs), "separate location anchors")
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, (row, raw, refs, name) in sorted(jobs.items()):
        fields, witness, wrong_choices = predict(va, jobs, read, proof, groups)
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
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=pins, proof=proof, groups=groups,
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
