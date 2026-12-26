"""Rebuild Rust collection code from source and verify complete node115 FDEs."""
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

EXPECTED_OFFLINE_LOG_EXACT = ['start bytes raw non_field slot callers baseline_mismatch', '0x2785420 136 132 132 0x64df4a0 1 115', '0x50f9890 136 132 132 0x64df4a0 2 115']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-bounded-collect.json")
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


def compile_collect(*flags):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=2", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        *flags, str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "probe6gather")


def slots(body, s, rel):
    return [s + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] for r in rel]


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
relative = {slot: add for slot, kind, add in struct.iter_unpack(
    "<QQq", elf[rela["offset"]:rela["offset"]+rela["size"]]) if kind == 8}
got, = [slot for slot, add in relative.items() if add == 0x635de30]
check(got == 0x64df4a0, "allocator slot")
targets = [int(line, 16) for line in (here / "starts.txt").read_text().splitlines()]
check(targets == [0x2785420, 0x50f9890], targets)
refs = {s: [] for s in targets}
# Decode from the FDE boundary, including construction of the owning iterator.
for start, offset, base, context in [(0x28cd7a0, 0x2554, 0x758, "r12"),
                                     (0x538cd30, 0x2562, 0x738, "r13"),
                                     (0x5397b50, 0x2562, 0x738, "r13")]:
    inst = list(decoder.disasm(elf[start+shift:ends[start]+shift], start))
    k, = [i for i, op in enumerate(inst) if op.address == start+offset]
    call = inst[k]
    check(call.mnemonic == "call" and call.size == 5, start)
    dest = call.operands[0].imm
    setup = [("lea", "rdx, [rcx + rdx*8]")]
    setup += [("mov", f"qword ptr [rsp + {base+8*i:#x}], {reg}")
              for i, reg in enumerate(("rcx", "rcx", "rax", "rdx", context))]
    setup += [("lea", "rdi, [rsp + 0x130]"), ("lea", f"rsi, [rsp + {base:#x}]")]
    check([(i.mnemonic, i.op_str) for i in inst[k-8:k]] == setup, start)
    check([(i.mnemonic, i.op_str) for i in inst[k+1:k+3]] ==
          [("movzx", "eax, word ptr [rsp + 0x130]"), ("cmp", "eax, 0x1a2")], start)
    refs[dest].append(dict(caller=start, site=call.address, iterator_offset=base, context=context))

(name, (body, rel)), = compile_collect("-Cllvm-args=-disable-tail-duplicate").items()
(_, (baseline, fields)), = compile_collect().items()
(_, (alternate, other)), = compile_collect("-Cllvm-args=-enable-tail-merge=false").items()
check(len(body) == len(baseline) == 136 and (body, rel) == (alternate, other), "builds")
check(fields == rel == [dict(offset=127, width=4, kind=9, addend=-4, symbol="_rjem_sdallocx")], rel)
check(body[127:131] == bytes(4), "unplaced displacement")
check([i for i in range(136) if body[i] != baseline[i]] == [115], "changed bytes")
check(116+struct.unpack_from("<b", baseline, 115)[0] == 134, "default branch")
check(body[100:102] == body[134:] == bytes.fromhex("5bc3"), "return tails")
controls = dict(default=baseline.hex(), merge_disabled_sha256=sha(alternate))
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
print("start bytes raw non_field slot callers baseline_mismatch")
for s in targets:
    end = ends[s]
    ident = f"node115-bounded-collect-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    ins = list(decoder.disasm(dst, s))
    check(len(dst) == 136 and ins[-1].address+ins[-1].size == end, s)
    branches = [(i.address-s, i.mnemonic, i.operands[0].imm-s) for i in ins if i.mnemonic.startswith("j")]
    check(branches == [(28, "je", 76), (58, "jae", 102), (74, "jne", 48), (114, "je", 100)], s)
    call, = [i for i in ins if i.mnemonic == "call"]
    check(call.address+call.disp_offset == s+127 and call.disp_size == 4 and
          call.operands[0].mem.base == capstone.x86.X86_REG_RIP and slots(dst, s, rel) == [got], s)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and refs[s], s)
    check(compare(baseline, dst, rel)["non_relocation_difference_offsets"] == [115], s)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        survives = compare(body, bad, rel)["relocation_qualified"]
        check(survives == (127 <= pos < 131) and (not survives or slots(bad, s, rel) != [got]), pos)
    print(hex(s), len(dst), result["raw_equal_bytes"], 132, hex(got), len(refs[s]), 115)
    records.append(dict(start=s, end=end, source_offset=0, symbol=name, calls=refs[s], relocations=rel,
                        comparison=result, branches=branches, allocator_slot=got,
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"Rust bounded in-place collection at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, checked loop, returns and allocator slot",
                         source=dict(path=str(archive), encoding="binary", offset=0,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
files = {archive: body, evidence: encode(dict(target_sha256=sha(elf), controls=controls, records=records)),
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
