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


helper = HERE.parent/"RE-002-node115-tokio-owned-link/rebuild.py"
checked(helper, "6749d3e80adf4484409ab24120229897af17ed3c8812f685a659d49cb328a71f")
shared = runpy.run_path(str(helper))
apply, predict, anchors = (shared[k] for k in ("apply", "predict", "anchors"))
PINS = {name: h for name, h in shared["PINS"].items() if "wave20-" in name}


def layout(raw, p):
    require(raw[p-49:p-46] == bytes.fromhex("488b82") and raw[p+4] == 0xba, "scheduler and size")
    return struct.unpack_from("<I", raw, p-46)[0], struct.unpack_from("<I", raw, p+5)[0]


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
            require(len(raw) == 425 and len(fields) == 10 and names[0] == "memcpy", "profile")
            key = layout(raw, fields[0][0])
            require(key not in methods and key[1]//8 in (574, 661), "probe layouts")
            methods[key] = (raw, fields, sec.name[6:], names, obj.name, i)
    require(len(methods) == 4, "probe count")
    return methods


def rebuild(args, pins=PINS, expected=4):
    checked(HERE/"probe.rs", "4f294ff6ddcb677b1b056a029852085e047debe75c269ee41c7a76a510030693")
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
    for family in proof["families"][2:]:
        for v in family:
            if v not in rows:
                pending.append(v)
                continue
            r = rows[v]
            raw, refs, name = shared["source"](r, files)
            require(r["end"] == frames[v][0] == v+len(raw) and "4bind" in name, "donor")
            jobs[v] = (r, raw, refs, name)
    require(len(jobs) == 8 and len(pending) == expected, "bind methods")
    records, predictions, alternatives, packed = [], [], [], bytearray()
    rejected = []
    for va in sorted(pending):
        family, = [g for g in proof["families"] if va in g]
        donors = sorted(set(family) & jobs.keys())
        scheduler, = {layout(jobs[v][1], jobs[v][2][0][0])[0] for v in donors}
        arm, = [r for r in proof["arms"] if va in (r[4], r[8])]
        sibling = arm[8] if va == arm[4] else arm[4]
        p, = {fields[0][0] for _, fields, *_ in methods.values()}
        other, count = layout(read(sibling), p)
        require(scheduler != other and len(donors) == 4, "other scheduler")
        raw, refs, name, names, unit, index = methods[scheduler, count]
        require(frames[va][0] == va+len(raw), "bind FDE")
        local = {**jobs, va: (None, raw, refs, name)}
        fields, witness = predict(va, local, read, proof, decode, by_size, ptr)
        witness.update(layout=[scheduler, count], donors=donors)
        for field, label in zip(fields, names, strict=True):
            field[2] = label
        predictions.append(witness)
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(image == target, "unmasked mismatch "+hex(va))
        for key, (candidate, positions, *_) in sorted(methods.items()):
            if key == (scheduler, count):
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
                    sha256=digest(image), offset=len(packed), id=f"node115-tokio-sized-bind-{va:x}",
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
