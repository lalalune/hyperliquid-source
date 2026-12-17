"""Recover Tokio OwnedTasks::bind FDEs using two fresh Rust payload layouts."""
import runpy
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

import capstone
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REGISTRY = "f675fbcda6cbadb1e9be5dd024e6d79175cb7189e8df359bb9d87f93352e8165"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


helper = HERE.parent/"RE-002-node115-tokio-paired-tasks-link/rebuild.py"
checked(helper, "97f54c124e2e37d97a42d6940a34a1a13fc37f0a20f851b3231f4ee321630efb")
shared = runpy.run_path(str(helper))
apply, predict, anchors = (shared[k] for k in ("apply", "predict", "paired"))
PINS = shared["PINS"]


def layout(raw):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    offset, = [i.disp for i in decoder.disasm(raw, 0)
               if i.mnemonic == "mov" and i.op_str.startswith("rax, qword ptr [rdx + ")]
    return offset, len(raw)


def compiler(directory):
    methods = {}
    for obj in sorted(directory.glob("sizeprobe.sizeprobe.*.rcgu.o")):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        prefix = ".text._ZN5tokio7runtime4task4list19OwnedTasks$LT$S$GT$4bind17"
        for i, sec in enumerate(elf.iter_sections()):
            if not sec.name.startswith(prefix):
                continue
            raw = sec.data()
            rels, = [r for r in elf.iter_sections() if r["sh_type"] == "SHT_RELA" and r["sh_info"] == i]
            syms = elf.get_section(rels["sh_link"])
            fields, names = [], []
            for entry in rels.iter_relocations():
                p, k, add = entry["r_offset"], entry["r_info_type"], entry["r_addend"]
                require(k in (2, 4, 9) and add == -4 and raw[p:p+4] == bytes(4), "relocation")
                name = syms.get_symbol(entry["r_info_sym"]).name
                fields.append((p, k, add))
                names.append(re.sub(r"\.llvm\.\d+$", "", name))
            key = layout(raw)
            require(key not in methods, "probe layouts")
            methods[key] = (raw, fields, sec.name[6:], names, obj.name, i)
    require(set(methods) == {(disp, n) for disp in (0x210, 0x220) for n in (485, 487)}, "layouts")
    return methods


def rebuild(args, pins=PINS, expected=5):
    checked(HERE/"probe.rs", "219631bffacb56066891658ed0709601c8721e8beea5422d92344194917f0b03")
    checked(HERE.parent/"RE-001-node115-foundation-blocking/Cargo.lock",
            "0d93dc24e13c3e08c68a49538b361d5c0f0cdb4c9bc9ff3e851b78108c03712e")
    checked(HERE.parent/"RE-001-node115-foundation-occurrences/Cargo.lock",
            "46e8c35a44a5a6f4f21e05040bbe175c9dd08c04e574430160c24217d1a26db0")
    methods = compiler(args.target_dir)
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
    proof, decode, by_size, ptr = anchors(elf, frames, read, rows)
    jobs, pending = {}, []
    for family in proof["families"]:
        for v in family:
            if v not in rows:
                pending.append(v)
                continue
            r = rows[v]
            if r["source"]["path"] not in files:
                continue
            raw, refs, name = shared["source"](r, files)
            require(r["end"] == frames[v][0] == v+len(raw) and "4bind" in name, "donor")
            jobs[v] = (r, raw, refs, name)
    require(len(jobs) == 15 and len(pending) == expected, "bind methods")
    records, predictions, alternatives, packed = [], [], [], bytearray()
    rejected = []
    for va in sorted(pending):
        family, = [g for g in proof["families"] if va in g]
        donors = sorted(set(family) & jobs.keys())
        scheduler, = {layout(jobs[v][1])[0] for v in donors}
        require(len(donors) >= 4, "scheduler donors")
        n = frames[va][0]-va
        raw, refs, name, names, unit, index = methods[scheduler, n]
        require(frames[va][0] == va+len(raw), "bind FDE")
        local = {**jobs, va: (None, raw, refs, name)}
        fields, witness = predict(va, local, read, proof, decode, by_size, ptr)
        witness.update(layout=[scheduler, n], donors=donors)
        for field, label in zip(fields, names, strict=True):
            field[2] = label
        predictions.append(witness)
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        for key, (candidate, positions, *_) in sorted(methods.items()):
            if key == (scheduler, n) or key[1] != n:
                continue
            require(positions == refs, "alternative profile")
            wrong = apply(candidate, va, fields)
            require(wrong != target, "alternative payload")
            rejected.append([va, key, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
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
        build = dict(unit=unit, section_index=index, symbol=name, fields=fields,
                     controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        info = dict(start=va, end=end, length=end-va, fde=fde, component="foundation",
                    dependency="vendored-crates", builds=[build], unlinked_sha256=digest(raw),
                    sha256=digest(image), offset=len(packed), id=f"node115-tokio-paired-layouts-{va:x}",
                    status="new", before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)))
        records.append(info)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, pins=pins, proof=proof,
                  rejected=rejected, records=records, predictions=predictions, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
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
