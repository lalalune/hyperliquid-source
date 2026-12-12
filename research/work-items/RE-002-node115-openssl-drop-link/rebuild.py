"""Link the remaining adjacent OpenSSL destructors and RawVec growers without reading node operands."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-002-node115-openssl-error-link"
if sha256((PRIOR / "rebuild.py").read_bytes()).hexdigest() != "5c722b0d2c2eed3806aa322b6b97c3be6b68d138c0c489e20e0d806ff4e5d573":
    raise ValueError("changed verifier")
previous = SimpleNamespace(**runpy.run_path(str(PRIOR / "rebuild.py")))
db, uw, require, digest = previous.db, previous.uw, previous.require, previous.digest
REPORT = "d843d356f34722946d38ada27f53e9eb8a234a5e6ff3574f762c79621fb73a7b"
SOURCE = "e5bfa8344f0539ea9f496fd97b5c84bb42a40569a32db5b2f1d38cd73b60e67e"
FIELDS = "f6a34918f9baf14f52224eff56e2ae72465413bb40991ee905dae09eca60fac4"
WAVE = "b9807f834400a7801500bced0129b341b8973e7feb388a674678b7d5e28f0f63"
LOCKS = {"thinlto-std-vendor-census/sv1": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
         "thinlto-wave3-census/w3_alloy25": "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"}


def rebuild(args, tmp):
    for path, sha in LOCKS.items():
        db.checked(HERE.parent / ("RE-002-node115-"+path) / "Cargo.lock", sha)
    sections = json.loads(db.checked(HERE / "source-fields.json", FIELDS))
    source = db.checked(HERE / "source-sections.bin", SOURCE)
    registry = json.loads(db.checked(args.registry, previous.REGISTRY))["windows"]
    previous_rows = {r["start"]: r for r in registry if previous.FIRST <= r["start"] < previous.END}
    proof = json.loads(db.checked(PRIOR / "linked-comparison.json", REPORT))
    covered = {r["start"]: r for r in proof["records"]}
    wave = json.loads(db.checked(HERE.parent / "RE-002-node115-thinlto-wave3-census/census.json", WAVE))["records"]
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    ts = elf.get_section_by_name(".text")
    text, base = ts.data(), ts["sh_addr"]
    lo, hi = db.bounds(elf, ".got")
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    dyn = elf.get_section_by_name(".dynsym")
    jumps = [dyn.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.plt").iter_relocations()]
    unwind = db.bounds(elf, ".plt")[0] + 16*(jumps.index("_Unwind_Resume")+1)
    helpers = {}
    jem = json.loads(db.checked(HERE.parent / "RE-002-node115-jemalloc-source-link/linked-comparison.json",
                                 previous.url.JEM))["records"]
    std = json.loads(db.checked(HERE.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    external = {name for s in sections for _, k, name, _ in s["fields"] if k == 9}
    for name in sorted(external):
        if name.startswith("_rjem_"):
            row, = [r for r in jem if r["builds"][0]["symbol"] == name]
            sha = row["sha256"]
        else:
            row, = [r for r in std if r["symbol"] == name]
            sha = row["target_body_sha256"]
        va = row["start"]
        require(digest(text[va-base:row["end"]-base]) == sha, "helper")
        slot, = [p for p, target in relative.items() if target == va and lo <= p < hi]
        helpers[name] = [va, slot]
    # Each Display/Error vtable pair points to the same drop implementation.
    slots = proof["relro"]["pointers"]
    vdata = {addr: target for addr, section, target in slots if section in (26, 29, 31)}
    require(len(vdata) == 10 and all(relative[addr] == target for addr, target in vdata.items()), "drop fields")
    functions = {}
    for section, index in [(26, 0), (29, 1), (31, 2)]:
        methods = [target for _, j, target in slots if j == section]
        require(methods[::2] == methods[1::2], "same pair")
        for target in methods[::2]:
            functions[target] = index
    ssl, = [a for a, i in functions.items() if i == 2]
    io_drop = max(a for a, i in functions.items() if i == 0 and a < ssl)
    stack = max(a for a, i in functions.items() if i == 1 and a < ssl)
    require((frames[io_drop]["end"]+15) & -16 == stack and (frames[stack]["end"]+15) & -16 == ssl,
            "consecutive sv1 destructors")
    cursor = 0x5d014a0
    for i in [3, 4, 5]:
        s = sections[i]
        functions[cursor] = i
        if i < 5:
            row, = [r for r in wave if r["start"] == cursor]
            require(s["unit"] == row["cgu"] and s["symbol"] == row["symbol"] and
                    s["sha256"] == row["source_body_sha256"] and row["end"] == cursor+s["length"], "wave 3")
        else:
            finish = cursor
        cursor = (cursor+s["length"]+15) & -16
    require(cursor == previous.TAIL and len(functions) == 8, "three alloc FDEs")
    direct = {"_Unwind_Resume": unwind, sections[0]["symbol"]: io_drop,
              ".text.unlikely."+sections[5]["symbol"]: finish}
    records, existing, compact = [], [], bytearray()
    slot = covered[0x5d01490]
    data = db.checked(PRIOR / "linked-code.bin", proof["code_sha256"])
    prefix = data[slot["offset"]:slot["offset"]+slot["end"]-slot["start"]]
    require(digest(prefix) == slot["sha256"], "TypeId prefix")
    keys = [dict(start=slot["start"], end=slot["end"], offset=0)]
    tail = bytearray(prefix)
    for va, i in sorted(functions.items()):
        s = sections[i]
        end = frames[va]["end"]
        raw = source[s["offset"]:s["offset"]+s["length"]]
        require(s["alignment"] == 16 and s["sha256"] == digest(raw) and len(raw) == end-va, "source FDE")
        details = [[p, k, name, helpers[name][1] if k == 9 else direct[name], a] for p, k, name, a in s["fields"]]
        fields = [(p, dest, a) for p, _, _, dest, a in details]
        code = db.prior.apply_pc32(raw, va, fields)
        target = text[va-base:end-base]
        require(code == target, "raw mismatch at "+hex(va))
        if i >= 3:
            keys.append(dict(start=va, end=end, offset=len(tail)))
            tail.extend(code)
        controls = []
        for n, (p, dest, a) in enumerate(fields):
            wrong = fields.copy()
            wrong[n] = (p, dest+1, a)
            bad = db.prior.apply_pc32(raw, va, wrong)
            require(bad != target, "shifted field")
            controls.append([p, digest(bad)])
        build = dict(unit=s["unit"], section_index=s["section_index"], symbol=s["symbol"], fields=details,
                     control_offset=controls[0][0], control_sha256=controls[0][1], controls=controls)
        record = dict(component="foundation", dependency="rust-alloc" if i >= 3 else "rust-core",
                      start=va, fde=frames[va]["fde"], sha256=digest(code), unlinked_sha256=digest(raw),
                      before_raw_equal_bytes=sum(a == b for a, b in zip(raw, code)), builds=[build])
        if i in (0, 3, 4, 5):
            old = previous_rows[va]
            require(old["end"] == end and old["target_body_sha256"] == digest(code), "registry FDE")
            record.update(id=old["id"], length=end-va)
            if i in (0, 5):
                require(old["source"]["body_sha256"] == digest(code), "previously exact")
                existing.append(record)
                continue
            require(old["source"]["body_sha256"] == digest(raw), "prior source")
            record["status"] = "upgrade"
        else:
            require(not any(r["start"] < end and r["end"] > va for r in registry), "no prior overlap")
            record.update(id=f"node115-openssl-drop-{va:x}", end=end, status="new")
        record["offset"] = len(compact)
        records.append(record)
        compact.extend(code)
    layout = uw.z.align_text(tmp, keys, tail, slot["start"])
    require(layout == text[slot["start"]-base:previous.TAIL-base], "complete tail with padding")
    result = dict(target_sha256=db.prior.TARGET, locks=LOCKS, openssl_error_sha256=REPORT, wave3_sha256=WAVE,
                  source_sha256=SOURCE, fields_sha256=FIELDS, registry_sha256=previous.REGISTRY,
                  jemalloc_sha256=previous.url.JEM, std_census_sha256=uw.z.CENSUS,
                  code_bytes=len(compact), code_sha256=digest(compact), helpers=helpers, direct=direct,
                  vtables=sorted(vdata.items()), previously_covered=existing, records=records,
                  text_layout=dict(first=slot["start"], stop=previous.TAIL, bytes=len(layout),
                                   padding=len(layout)-len(tail), sha256=digest(layout)))
    return {"linked-code.bin": compact, "linked-text.bin": layout,
            "linked-comparison.json": (json.dumps(result, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed "+name)
        print(digest(data), name)
