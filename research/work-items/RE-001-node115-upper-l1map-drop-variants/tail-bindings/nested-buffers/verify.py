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

EXPECTED_OFFLINE_LOG_EXACT = ['start bytes raw non_field outer fields_read skip_targets fields offset', '0x5945b10 140 128 124 0 184,48,88,472,336,376 35,66,66,97,138,138 31,62,93,134 0', '0x5947070 140 128 124 0 192,56,96,488,352,392 35,66,66,97,138,138 31,62,93,134 140', '0x59485b0 140 128 124 0 184,48,88,472,336,376 35,66,66,97,138,138 31,62,93,134 0', '0x5949290 140 128 124 0 184,48,88,472,336,376 35,66,66,97,138,138 31,62,93,134 0', '0x594a010 149 137 133 1 0,184,48,88,472,336,376 147,44,75,75,106,147,147 40,71,102,143 280', '0x594ac40 140 128 124 0 192,56,96,488,352,392 35,66,66,97,138,138 31,62,93,134 140', '0x594af20 140 128 124 0 184,48,88,472,336,376 35,66,66,97,138,138 31,62,93,134 0', '0x594b2c0 140 128 124 0 192,56,96,488,352,392 35,66,66,97,138,138 31,62,93,134 140', '0x594bee0 149 137 133 1 0,192,56,96,488,352,392 147,44,75,75,106,147,147 40,71,102,143 429', '0x594c490 140 128 124 0 192,56,96,488,352,392 35,66,66,97,138,138 31,62,93,134 140']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-nested-buffers.json")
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


def compile_chains(*extra):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        *extra, str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place.*probe[.][.]Chain")


def slots(body, s, rel):
    return [s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


def describe(body, name, rel):
    # The field at +136 is declared first. Each nested tag can skip the
    # second allocation in its pair, even when the first was nonempty.
    outer = "option..Option" in name
    check(len(body) == (149 if outer else 140), name)
    first, second = ((48, 336) if "$5_usize" in name else (56, 352))
    check(f"${(second-first-160)//8}_usize" in name, name)
    boundary = len(body)-2
    check(body[boundary:] == b"\x5b\xc3", name)
    after = [r["offset"]+4 for r in rel]
    check(after[-1] == boundary, name)
    plan = [(0, "je", boundary)] if outer else []
    for k, base in enumerate((first, second)):
        plan.extend([(base+136, "jle", after[2*k]), (base, "je", after[2*k+1]),
                     (base+40, "jle", after[2*k+1])])
    ins = list(decoder.disasm(body, 0))
    branches = [k for k, i in enumerate(ins) if i.mnemonic in ("je", "jle")]
    check(len(plan) == len(branches), name)
    result = []
    for k, (disp, kind, skip) in zip(branches, plan):
        test, jump = ins[k-1:k+1]
        check(jump.mnemonic == kind and jump.operands[0].imm == skip, name)
        if kind == "je":
            check(test.mnemonic == "cmp" and test.operands[0].size == 4
                  and test.operands[1].imm == 2, name)
            mem = test.operands[0].mem
        else:
            load, ptr, scale, flags = ins[k-2], ins[k+1], ins[k+2], ins[k+3]
            check(test.mnemonic == "test" and test.op_str == "rsi, rsi", name)
            check(load.mnemonic == "mov" and load.op_str.startswith("rsi, "), name)
            mem = load.operands[1].mem
            check(ptr.mnemonic == "mov" and ptr.op_str.startswith("rdi, ") and
                  ptr.operands[1].mem.base == capstone.x86.X86_REG_RBX and ptr.disp == disp+8, name)
            check(scale.mnemonic == "shl" and scale.op_str == "rsi, 5" and
                  flags.mnemonic == "xor" and flags.op_str == "edx, edx", name)
        base_reg = capstone.x86.X86_REG_RDI if disp in (0, first+136) else capstone.x86.X86_REG_RBX
        check(mem.base == base_reg and mem.disp == disp, name)
        result.append(dict(field=disp, kind=kind, branch=jump.address,
                           operand=jump.address+jump.imm_offset, skip=skip))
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
    check(len(rel) == 4 and all((r["kind"], r["addend"], r["width"], r["symbol"]) ==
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
check(len(groups) == 4 and sum(len(names) for names, _ in groups.values()) == 4, "inventory")
# A shared concrete type changes the optional destructor into a short
# delegating branch. Follow its compiler relocation, never register it.
shared = compile_chains("--cfg", "shared")
controls = []
for name, (code, fixups) in sorted(shared.items()):
    if "option..Option" not in name:
        continue
    check(code == bytes.fromhex("833f020f8500000000c3"), name)
    r, = fixups
    check((r["kind"], r["offset"], r["addend"], r["width"]) == (4, 5, -4, 4), name)
    callee = r["symbol"].removeprefix(".text.")
    plain, fields = shared[callee]
    check(plain in groups and groups[plain][1] == fields, name)
    (wrapped,) = [b for b, (names, _) in groups.items() if name in names]
    check(wrapped[:1] == plain[:1] and wrapped[10:] == plain[1:], name)
    controls.append(dict(symbol=name, code=code.hex(), relocation=r, callee_sha256=sha(plain)))
check(len(controls) == 2 and len({c["callee_sha256"] for c in controls}) == 2, "controls")
targets = [int(s, 16) for s in (here / "starts.txt").read_text().splitlines()]
check(len(targets) == 10 and sorted(set(targets)) == targets, "cohort")
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
# dd5460f05e landed while the pair-layout comparison was in review.
existing = {0x5947070, 0x594a010, 0x594ac40, 0x594b2c0, 0x594c490}
records, selected, offsets = [], [], {}
blob = bytearray()
print("start bytes raw non_field outer fields_read skip_targets fields offset")
for s in targets:
    end = ends[s]
    ident = f"node115-nested-buffer-{s:x}"
    peers = [w for w in windows if w["start"] < end and s < w["end"]]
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
        bad[guard["operand"]] ^= 1
        check(not compare(body, bad, rel)["relocation_qualified"], "skip control")
    def column(key):
        return ",".join(str(g[key]) for g in guards)
    print(hex(s), len(body), result["raw_equal_bytes"], len(body)-4*len(rel),
          int(len(guards) == 7), column("field"), column("skip"),
          ",".join(str(r["offset"]) for r in rel), off)
    records.append(dict(start=s, end=end, source_offset=off, guards=guards, symbols=names, relocations=rel,
                        allocator_slots=slots(dst, s, rel), comparison=result,
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    if s in existing:
        peer, = peers
        check(peer["id"] == f"node115-foundation-drop-layouts-{s:x}" and
              (peer["start"], peer["end"]) == (s, end) and
              peer["source"]["body_sha256"] == sha(body) and
              peer["target_body_sha256"] == sha(dst), hex(s))
        continue
    check(all(w["id"] == ident for w in peers), hex(s))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Nested Rust buffer drops at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol and guarded sized allocator references",
                         source=dict(path=str(archive), encoding="binary", offset=off,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
check(len(offsets) == len(groups), "unused shape")
check(len(selected) == 5, "new comparisons")
files = {archive: bytes(blob), evidence: encode(dict(target_sha256=sha(elf), records=records, controls=controls)),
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
