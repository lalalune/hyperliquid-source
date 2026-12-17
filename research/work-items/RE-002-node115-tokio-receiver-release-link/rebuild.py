"""Reconstruct Tokio receiver destruction from calls, paired pop layouts and cleanup guards."""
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
    "RE-002-node115-rust-vendor-wave5-census/bodies.bin":
        "6352e6ad579913d9402b7f79eebe22c5ee6f2807ac0524ce14d03781ea74e86f",
    "RE-002-node115-rust-vendor-wave5-census/census.json":
        "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
    "RE-002-node115-rust-vendor-wave7-census/bodies.bin":
        "4c7fae17a7c5c7169fe90c8ebc067c687648b94776d6043b66a12facd237edd9",
    "RE-002-node115-rust-vendor-wave7-census/census.json":
        "d6cad30da2061f2b50143d921e61de5daa906fd22b2ca37d76c6ef09da7409cf",
}
POPS = "e4e31ccff7c8b26eb33013db279772d4ed4092a03df4d0e1e56b23636000d438"
RAW = "61dc2001863df26331cda9b2012d17365c11a5c2eb8e5748f74faab91911806a"
PROBE = "5d187a95f8bd4f76fc0e61a58fe77a2492d5cc2500075dda09c5bde481617bd1"
CALLERS = (0x2c8d170, 0x2c8da50, 0x2c89a60, 0x2c82360, 0x2ca3c80, 0x2c85f20)
LAYOUTS = {
    297: "wake guard guard notify guard unwind panic",
    493: "wake pop free pop pop free pop cleanup notify guard unwind panic",
    353: "wake pop cleanup pop notify guard unwind panic",
    393: "wake pop cleanup pop pop notify guard unwind panic",
}
DONORS = {
    "wake": [[0x14e3600, 113], [0x16fb9f0, 113]],
    "cleanup": [[0x14e3600, 406], [0x16fb9f0, 403]],
    "notify": [[0x14e3600, 420], [0x16fb9f0, 417]],
    "free": [[0x14d4a80, 92], [0x16f3020, 94]],
    "unwind": [[0x15fb550, 487], [0x15fb750, 449]],
    "panic": [[0x14d4a80, 193], [0x16f3020, 211]],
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


def compiler(directory):
    name = "mpsc..chan..Rx"
    options = []
    for obj in sorted((directory/"release").glob("queueprobe.queueprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for i, sec in enumerate(elf.iter_sections()):
            if not sec.name.startswith(".text.") or name not in sec.name or "4drop17" not in sec.name:
                continue
            raw = sec.data()
            if len(raw) != 393:
                continue
            rel, = [r for r in elf.iter_sections() if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            syms = elf.get_section(rel["sh_link"])
            fields, names = [], []
            for entry in rel.iter_relocations():
                p, k, add = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (4, 9) and add == -4 and raw[p:p+4] == bytes(4), "object relocation")
                symbol = syms.get_symbol(entry["r_info_sym"])
                label = symbol.name or elf.get_section(symbol["st_shndx"]).name
                fields.append((p, k, add))
                names.append(re.sub(r"\.llvm\.\d+$", "", label))
            require(len(fields) == 9 and len({names[j] for j in (1, 3, 4)}) == 1, "pop repetitions")
            options.append((raw, fields, dict(symbol=sec.name[6:].split(".llvm.")[0], names=names,
                                               unit=obj.name, section_index=i)))
    require(len(options) == 3, "release options")
    return options


def predict(elf, frames, read):
    receiver = HERE.parent/"RE-002-node115-tokio-mpsc-receivers-link"
    library = json.loads(checked(receiver/"linked-comparison.json", POPS))
    corpus = checked(receiver/"unlinked-code.bin", RAW)
    rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    fixed = {}
    for key, donors in DONORS.items():
        fixed[key], = {pc(read(u), u, p) for u, p in donors}

    def direct(v):
        return [i.operands[0].imm for i in decoder.disasm(read(v), v)
                if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
                and i.operands[0].imm != fixed["unwind"]]

    def rip(v):
        return [i.address+i.size+op.mem.disp for i in decoder.disasm(read(v), v)
                for op in i.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]

    def fit(t, dest):
        raw = corpus[t["offset"]:t["offset"]+t["length"]]
        require(t["sha256"] == digest(raw), "pop template")
        return apply(raw, dest, t["fields"]) == read(dest)

    routes = []
    for u in CALLERS:
        va, = direct(u)
        require(len(read(u)) == 80 and pc(read(u), u, 8) == va and va not in CALLERS, "receiver drop caller")
        slot, check, panic = rip(u)
        require(slot == check and panic == fixed["panic"], "shared release slot")
        slow = rel[slot]
        remote, = direct(slow)
        t, = [t for t in library["templates"] if t["units"] == 16 and fit(t, remote)]
        dest, = [r["start"] for r in library["records"] if r["builds"][0]["symbol"] == t["symbol"]
                 and library["templates"][r["builds"][0]["template"]]["units"] == 1]
        local, = [s for s in library["templates"] if s["units"] == 1 and s["symbol"] == t["symbol"]]
        require(local["block"] == t["block"] and fit(local, dest), "matched pop layout")
        routes.append(dict(caller=u, start=va, slot=slot, slow=slow, remote=remote, pop=dest, symbol=t["symbol"]))
    require(len({r["start"] for r in routes}) == len(routes), "distinct drops")

    guards = {}
    pops = {r["pop"] for r in routes}
    indirect = re.compile(rb"\xff[\x15\x25]")
    for v, (end, _) in sorted(frames.items()):
        if not 40 <= end-v <= 240:
            continue
        raw = read(v)
        if b"\xe8" not in raw:
            continue
        if not any(m.end()+4 <= len(raw) and pc(raw, v, m.end()) == fixed["cleanup"]
                   for m in indirect.finditer(raw)):
            continue
        if fixed["cleanup"] not in rip(v):
            continue
        for dest in pops.intersection(direct(v)):
            guards.setdefault(dest, []).append(v)
    for r in routes:
        r["guard"], = guards[r["pop"]]
    require(len(pops) == len(guards) == len(routes), "unique guards")
    return dict(routes=routes, constants=fixed, donors=DONORS)


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def rebuild(args, pins=PINS):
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
    checked(HERE.parent/"RE-002-node115-tokio-mpsc-senders-link/release.rs", PROBE)
    proof = predict(elf, frames, read)
    records, trials, alternatives = [], [], []
    original, packed = bytearray(), bytearray()
    for route in sorted(proof["routes"], key=lambda r: r["start"]):
        va = route["start"]
        end, fde = frames[va]
        roles = LAYOUTS[end-va].split()
        refs = dict(proof["constants"], pop=route["pop"], guard=route["guard"])
        row = rows.get(va)
        if row:
            raw, sites, name = source(row, files)
            require("mpsc..chan..Rx" in name, "receiver")
            options = [(raw, sites, dict(symbol=name, names=[None]*len(sites),
                                         source=row["source"], relocations=row["relocations"]))]
        else:
            require(va == 0x2cda0b0, "unregistered method")
            options = compiler(args.target_dir)
        winners = []
        for raw, sites, build in options:
            require(len(raw) == end-va, "complete FDE")
            fields = [[p, k, n, refs[key], add] for (p, k, add), n, key in
                      zip(sites, build["names"], roles, strict=True)]
            image = apply(raw, va, fields)
            target = read(va)
            if not row:
                entry = dict(offset=len(original), symbol=build["symbol"], fields=fields,
                             sha256=digest(raw), linked_sha256=digest(image),
                             differences=sum(a != b for a, b in zip(target, image)))
                trials.append(entry)
                original.extend(raw)
            if target == image:
                winners.append((raw, fields, build, image))
        (raw, fields, build, image), = winners
        controls = []
        for i, (field, role) in enumerate(zip(fields, roles, strict=True)):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
            if role in ("guard", "pop"):
                for other in proof["routes"]:
                    if other is route:
                        continue
                    trial[i][3] = other[role]
                    wrong = apply(raw, va, trial)
                    require(wrong != target, "alternative "+role)
                    alternatives.append([va, field[0], other[role], digest(wrong),
                                         sum(a != b for a, b in zip(target, wrong))])
        build.update(fields=fields, roles=roles, controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                    dependency="vendored-crates", builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed),
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        if row:
            require(row["target_body_sha256"] == digest(image) and row["component"] == info["component"]
                    and row["dependency"] == info["dependency"], "census metadata")
            info.update(id=row["id"], status="upgrade", prior_sha256=digest(raw))
        else:
            info.update(id=f"node115-tokio-receiver-release-{va:x}", status="new")
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=pins, proof=proof,
                  records=records, trials=trials, alternatives=alternatives, options_sha256=digest(original),
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"release-options.bin": original, "linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
