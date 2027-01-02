"""Rebuild Tokio blocking methods from held-out cohorts and independent tables."""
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
BUILDER = "7dd28ce599f74b6fb490a9e545a42139f555c53ff3d72ffc2398327317cca689"
CONTEXT = "9a6efb2ac6e0db0e509ab5ace7d06904362b4fc550945646cc705d1c3281b5ca"
SPAWN = "56b3eed616429b766168d256b77a4b7073175a14a12fc78387c023b9b07610a5"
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


def section(deps, unit, index):
    path, = sorted(deps.glob(f"driver.blocking.blocking.*-cgu.{unit}.rcgu.o.rcgu.o"))
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    source = elf.get_section(index)
    reloc, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    syms = elf.get_section(reloc["sh_link"])
    fields = []
    for r in reloc.iter_relocations():
        symbol = syms.get_symbol(r["r_info_sym"])
        name = symbol.name or elf.get_section(symbol["st_shndx"]).name
        # Local LLVM suffixes include build paths. Keep Rust symbol hashes.
        fields.append((r["r_offset"], r["r_info_type"], name.partition(".llvm.")[0], r["r_addend"]))
    return source.name.partition(".llvm.")[0], source.data(), fields


def inputs(deps):
    pins = {
        "blocking/Cargo.toml": "3ba754cd9df4108d41abbe80b7326e60f1b9b4445e03a8d6f9dcbb14a4391a31",
        "blocking/Cargo.lock": "0d93dc24e13c3e08c68a49538b361d5c0f0cdb4c9bc9ff3e851b78108c03712e",
        "blocking/lib.rs": "274a4351186453c98a46bb15e985c93243acad4aa8d90e50de9e4fd5529475d2",
        "blocking-handoff/driver.rs": "246a0f3c28811888f008313a153e4f21d332e1b147632f68165cbbd208f319a0",
        "blocking-handoff/build.sh": "5389cd47126f0cdf4c07d3b306445f7b2151302abb53b892f7c477520c734d42",
        "occurrences/Cargo.toml": "dcea9350ff0609be04d3347906ab0bed99b7781e0e5cb05941b9dca6ae313b76",
        "occurrences/Cargo.lock": "46e8c35a44a5a6f4f21e05040bbe175c9dd08c04e574430160c24217d1a26db0",
    }
    for path, sha in pins.items():
        checked(HERE.parent/("RE-001-node115-foundation-"+path), sha)
    checked(ROOT/"src/node115-base/src/blocking.rs",
            "e662ee5558f722a39d253667a9d448494c99499a127b18f6c62c3b13ab853152")
    ctx, body, refs = section(deps, 3, 97)
    spawn, work, tasks = section(deps, 2, 19)
    table, data, slots = section(deps, 1, 56)
    require("context14with_scheduler" in ctx and digest(body) == CONTEXT and
            "pool14spawn_blocking" in spawn and digest(work) == SPAWN, "compiler bodies")
    require(len(refs) == 23 and len(tasks) == 21 and
            all(k in (2, 4, 9, 22) and a == -4 for _, k, _, a in refs+tasks), "fields")
    require([(p, k) for p, k, s, _ in refs if ".text."+s == spawn] == [(377, 4)], "worker")
    require([(p, k) for p, k, s, _ in tasks if ".data.rel.ro."+s == table] == [(167, 2)], "vtable")
    roles = ("poll", "schedule", "dealloc", "try_read_output", "drop_join_handle_slow",
             "drop_abort_handle", "shutdown")
    require(len(slots) == 7 and data == bytes(56)+struct.pack("<3Q", 88, 32, 48), "task data")
    for i, (p, k, s, add) in enumerate(slots):
        require((p, k, add) == (8*i, 1, 0) and "task3raw" in s and roles[i] in s, "slot")
    return {CONTEXT: (3, 97, ctx, body, refs, 377), SPAWN: (2, 19, spawn, work, tasks, 167)}, \
        dict(unit=1, section=56, name=table, data=data.hex(), slots=slots)


def anchors(elf, frames, read, abort, layout):
    builder = HERE.parent/"RE-002-node115-tokio-builder-link/linked-comparison.json"
    proof = json.loads(checked(builder, BUILDER))
    va = 0x5cf9600
    r, = [r for r in proof["records"] if r["start"] == va]
    tls, = [v for v in proof["builder_tls"] if v[:4] == ["driver-tokio-14", 136, 3344, 22]]
    offset = struct.unpack_from("<i", read(va), tls[2])[0]
    require(digest(read(va)) == r["sha256"] and read(va)[3341:3348].hex() == tls[8], "TLS")
    require(digest(read(abort["start"])) == abort["target_body_sha256"], "abort")
    pointers = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    tables = sorted(p-40 for p, f in pointers.items() if f == abort["start"])
    section = elf.get_section_by_name(".data.rel.ro")
    data = section.data()
    methods, = {tuple(pointers[t+8*i] for i in range(7)) for t in tables}
    require(len(tables) == 14 and all(m in frames for m in methods), "task callbacks")
    for t in tables:
        i = t-section["sh_addr"]
        require(i >= 0 and data[i:i+80].hex() == layout["data"], "task layout")
    return dict(builder=va, tls=tls, offset=offset, abort=abort["start"], tables=tables, methods=methods)


def predict(va, cohort, universe, raw, refs, key, tls, read):
    peers = sorted(set(cohort)-{va})
    require(len(peers) == 13 and all(peer+len(raw) <= va or va+len(raw) <= peer for peer in peers),
            "held-out method")
    fields = []
    for p, k, s, add in refs:
        if k == 22:
            require(p == 14 and "context7CONTEXT" in s, "context TLS")
            dst = tls
        else:
            values = {v+p-add+struct.unpack_from("<i", read(v), p)[0] for v in peers}
            if p == key:
                require(len(values) == len(peers) and values < universe, "distinct peers")
                dst, = universe-values
            else:
                dst, = values
        fields.append([p, k, s, dst, add])
    return fields, peers


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        if k == 22:
            require(image[p-3:p].hex() == "4c8b3d", "GOTTPOFF")
            image[p-3:p] = bytes.fromhex("49c7c7")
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

    templates, layout = inputs(args.target_dir)
    ledger = json.loads(checked(args.registry, REGISTRY))
    groups = {h: {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"
                  and r["id"].startswith("node115-foundation-blocking-") and r["source"]["body_sha256"] == h}
              for h in templates}
    require(all(len(group) == 14 for group in groups.values()), "cohorts")
    abort, = [r for r in ledger["windows"] if r["target"] == "node115" and
              r["id"].startswith("node115-foundation-blocking-handoff-") and "drop_abort_handle" in r["label"]]
    proof = anchors(elf, frames, read, abort, layout)
    rows = groups[CONTEXT] | groups[SPAWN]
    require(len(rows) == 28 and all(row["end"] == frames[v][0] for v, row in rows.items()), "FDEs")
    records, predictions, alternatives, packed = [], [], [], bytearray()
    for va, row in sorted(rows.items()):
        h = row["source"]["body_sha256"]
        unit, index, name, raw, refs, key = templates[h]
        universe = set(groups[SPAWN]) if h == CONTEXT else set(proof["tables"])
        fields, peers = predict(va, groups[h], universe, raw, refs, key, proof["offset"], read)
        j, = [j for j, f in enumerate(fields) if f[0] == key]
        dst = fields[j][3]
        predictions.append(dict(start=va, peers=peers, key=key, predicted=dst))
        image = apply(raw, va, fields)
        end, fde = frames[va]
        target = read(va)
        require(digest(image) == row["target_body_sha256"] and image == target, "unmasked mismatch "+hex(va))
        controls = []
        for i, field in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([field[0], digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        for other in sorted(universe-{dst}):
            trial = [r.copy() for r in fields]
            trial[j][3] = other
            wrong = apply(raw, va, trial)
            require(wrong != target, "other destination")
            alternatives.append([va, other, digest(wrong), sum(a != b for a, b in zip(target, wrong))])
        build = dict(unit=f"driver-blocking-{unit}", section_index=index, symbol=name.removeprefix(".text."),
                     fields=fields, controls=controls, control_offset=controls[0][0], control_sha256=controls[0][1])
        records.append(dict(id=row["id"], status="upgrade", start=va, end=end, length=end-va, fde=fde,
                            component=row["component"], dependency=row["dependency"], builds=[build],
                            unlinked_sha256=h, prior_sha256=h, sha256=digest(image), offset=len(packed),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target))))
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=REGISTRY, builder_sha256=BUILDER, source_table=layout,
                  proof=proof, records=records, predictions=predictions, alternatives=alternatives,
                  code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("registry", "target-dir"):
        parser.add_argument("--"+arg, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
