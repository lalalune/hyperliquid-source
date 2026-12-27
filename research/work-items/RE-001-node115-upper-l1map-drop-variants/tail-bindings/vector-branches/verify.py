"""Rebuild Rust drop glue from source and verify complete node115 FDEs."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections

EXPECTED_OFFLINE_LOG_EXACT = ['start bytes raw non_field layout capacities skip_targets fields offset', '0x22fe8a0 135 111 111 Six 0,24,48,72,96,120 24,45,66,87,108,133 20,41,62,83,104,129 0', '0x29e2640 117 101 101 Wide 64,88,112,136 29,58,83,115 25,54,79,111 135', '0x29e7300 117 101 101 Wide 64,88,112,136 29,58,83,115 25,54,79,111 135', '0x29eeca0 117 101 101 Wide 64,88,112,136 29,58,83,115 25,54,79,111 135', '0x29ef4c0 85 73 73 Triple 0,24,48 32,57,83 28,53,79 252', '0x2f02a40 117 101 101 Wide 64,88,112,136 29,58,83,115 25,54,79,111 135', '0x3d11360 90 74 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x3d16950 118 98 98 Five 16,48,80,104,160 25,46,67,88,116 21,42,63,84,112 427', '0x3ddd9f0 90 74 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x3f419a0 90 74 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x46ee6d0 90 74 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x487a8d0 90 74 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x4e51f90 90 74 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x51c4100 70 58 58 Compact 32,56,80 25,46,68 21,42,64 545', '0x56316d0 70 61 58 Spaced 16,40,80 25,46,68 21,42,64 615', '0x563ccc0 90 78 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337', '0x5b257c0 90 78 74 Four 0,32,64,88 24,45,66,88 20,41,62,84 337']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-buffer-chains.json")
index = Path("research/byte-windows.json")
evidence = here / "records.json"
archive = here / "bodies.bin"
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def compile_chains():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place.*probe[.][.]")


def slots(body, s, rel):
    return [s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


# Byte offsets from the repr(C) representatives. Only Six has an optional final field.
layouts = {
    "Four": [0, 32, 64, 88],
    "Five": [16, 48, 80, 104, 160],
    "Six": [0, 24, 48, 72, 96, 120],
    "Wide": [64, 88, 112, 136],
    "Triple": [0, 24, 48],
    "Compact": [32, 56, 80],
    "Spaced": [16, 40, 80],
}


def describe(body, name, rel):
    layout = name.split("probe..")[1].split("$")[0]
    ins = list(decoder.disasm(body, 0))
    branches = [k for k, i in enumerate(ins) if i.mnemonic in ("je", "jle")]
    check(len(branches) == len(layouts[layout]) == len(rel), name)
    result = []
    for n, (k, cap, field) in enumerate(zip(branches, layouts[layout], rel)):
        load, test, branch, ptr = ins[k-2:k+2]
        base = "rdi" if n == 0 else "rbx"
        reg = load.reg_name(load.operands[0].reg)
        check(load.mnemonic == "mov" and load.reg_name(load.operands[1].mem.base) == base
              and load.disp == cap and test.mnemonic == "test" and test.op_str == f"{reg}, {reg}", name)
        check(ptr.mnemonic == "mov" and ptr.op_str.startswith("rdi, ") and
              ptr.reg_name(ptr.operands[1].mem.base) == "rbx" and ptr.disp == cap+8, name)
        kind = "jle" if layout == "Six" and n == 5 else "je"
        skip = field["offset"] + 4
        check(branch.mnemonic == kind and branch.size == 2 and branch.operands[0].imm == skip, name)
        if n+1 < len(branches):
            check(skip == ins[branches[n+1]-2].address, name)
        else:
            check(body[skip:] == bytes.fromhex("5bc3"), name)
        result.append(dict(capacity=cap, pointer=cap+8, branch=branch.address, kind=kind, skip=skip))
    return result


check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
emit = bool(sys.argv[1:])
elf = Path("artifacts/node/115/hl-node").read_bytes()
fde = Path("work/index/node-115-fde.tsv").read_bytes()
check(sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
check(sha(fde) == "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447", "index")
ends = {int(r["start_va"], 16): int(r["end_va"], 16)
        for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
sec = {s["name"]: s for s in sections(elf)}
shift = sec[".text"]["offset"] - sec[".text"]["address"]
rela = sec[".rela.dyn"]
got, = [slot for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8 and add == 0x635de30]
check(got == 0x64df4a0, "allocator")
groups = {}
for name, (body, rel) in sorted(compile_chains().items()):
    check(3 <= len(rel) <= 6 and all((r["kind"], r["addend"], r["width"], r["symbol"]) ==
          (9, -4, 4, "_rjem_sdallocx") for r in rel), name)
    ins = list(decoder.disasm(body, 0))
    edges = [i for i in ins if i.mnemonic in ("call", "jmp")]
    check(sum(i.size for i in ins) == len(body) and [i.mnemonic for i in edges] == ["call"]*(len(rel)-1) + ["jmp"], name)
    for i, r in zip(edges, rel):
        check(i.operands[0].type == capstone.CS_OP_MEM and
              i.operands[0].mem.base == capstone.x86.X86_REG_RIP and
              i.disp_size == 4 and i.disp == 0 and i.address+i.disp_offset == r["offset"], name)
    names, previous = groups.setdefault(body, ([], rel))
    check(previous == rel, name)
    names.append(name)
check(len(groups) == 7 and sum(len(names) for names, _ in groups.values()) == 7, "inventory")
targets = [int(s, 16) for s in (here / "starts.txt").read_text().splitlines()]
check(len(targets) == 17 and sorted(set(targets)) == targets, "cohort")
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected, offsets = [], [], {}
blob = bytearray()
print("start bytes raw non_field layout capacities skip_targets fields offset")
for s in targets:
    end = ends[s]
    ident = f"node115-buffer-chain-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    (body, names, rel), = [(b, ns, rs) for b, (ns, rs) in groups.items()
                           if len(b) == len(dst) and compare(b, dst, rs)["relocation_qualified"]]
    check(slots(dst, s, rel) == [got]*len(rel), hex(s))
    check(not compare(bytes([dst[0]^1])+dst[1:], body, rel)["relocation_qualified"], "opcode control")
    for r in rel:
        bad = bytearray(dst)
        bad[r["offset"]] ^= 1
        check(compare(body, bad, rel)["relocation_qualified"] and slots(bad, s, rel) != [got]*len(rel),
              "slot control")
    if body not in offsets:
        offsets[body] = len(blob)
        blob.extend(body)
    off = offsets[body]
    result = compare(body, dst, rel)
    guards = describe(body, names[0], rel)
    for guard in guards:
        bad = bytearray(dst)
        bad[guard["branch"]+1] ^= 1
        check(not compare(body, bad, rel)["relocation_qualified"], "skip control")
    def column(key):
        return ",".join(str(g[key]) for g in guards)
    print(hex(s), len(body), result["raw_equal_bytes"], len(body)-4*len(rel),
          names[0].split("probe..")[1].split("$")[0], column("capacity"), column("skip"),
          ",".join(str(r["offset"]) for r in rel), off)
    records.append(dict(start=s, end=end, source_offset=off, guards=guards, symbols=names, relocations=rel,
                        allocator_slots=slots(dst, s, rel), comparison=result,
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"{len(rel)} Rust buffer drops at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol and guarded sized allocator references",
                         source=dict(path=str(archive), encoding="binary", offset=off,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
check(len(offsets) == len(groups), "unused shape")
files = {archive: bytes(blob), evidence: encode(dict(target_sha256=sha(elf), records=records)),
         shard: encode(dict(schema_version=1, windows=selected))}
db = json.loads(index.read_bytes())
for file in (archive, evidence):
    db["evidence_sha256"][str(file)] = sha(files[file])
if str(shard) not in db["shards"]:
    db["shards"].append(str(shard))
files[index] = encode(db)
for file, data in files.items():
    if emit:
        file.write_bytes(data)
    else:
        check(file.read_bytes() == data, file)
