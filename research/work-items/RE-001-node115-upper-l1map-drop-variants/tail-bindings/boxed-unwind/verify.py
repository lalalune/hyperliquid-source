"""Rebuild Rust boxed cleanup from source and verify complete node115 FDEs."""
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
from foundation_lsda_call_site import decode_lsda

EXPECTED_OFFLINE_EXACT = ['start size raw non_field drop slot resume lsda', '0x14cb6b0 64 46 46 0x14c5450 0x64df4a0 0x63f0a50 0x172f60', '0x14cb810 64 46 46 0x14c55a0 0x64df4a0 0x63f0a50 0x172f90', '0x29e5210 584 48 46 0x29ee570 0x64df4a0 0x63f0a50 0x24c128', '0x29f2690 584 46 46 0x29ee570 0x64df4a0 0x63f0a50 0x24d78c', '0x2a01970 64 46 46 0x29f12b0 0x64df4a0 0x63f0a50 0x24e324', '0x4ecdd30 64 46 46 0x4e52060 0x64df4a0 0x63f0a50 0x37f174']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-boxed-unwind.json")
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


def compile_boxes(*flags):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=2", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        *flags, str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "^dispose_"), obj.read_bytes()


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


def contents(image, section):
    return image[section["offset"]:section["offset"]+section["size"]]


def resume_plt(addr):
    stub = elf[addr+shift:addr+shift+6]
    check(stub[:2] == b"\xff%", "PLT jump")
    cell = addr + 6 + struct.unpack_from("<i", stub, 2)[0]
    info, = [i for a, i, _ in struct.iter_unpack("<QQq", contents(elf, sec[".rela.plt"])) if a == cell]
    check(info & 0xffffffff == 7, "JUMP_SLOT")
    pos, = struct.unpack_from("<I", contents(elf, sec[".dynsym"]), (info >> 32)*24)
    check(contents(elf, sec[".dynstr"])[pos:].split(b"\0", 1)[0] == b"_Unwind_Resume", cell)
    return cell


compiled, image = compile_boxes()
abort, _ = compile_boxes("-Cpanic=abort")
objsec = {i["name"]: i for i in sections(image)}
tables = {int(r["start_va"], 16): int(r["lsda_va"], 16)
          for r in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if r["lsda_va"].startswith("0x")}
handlers = sec[".gcc_except_table"]
gcc = contents(elf, handlers)
resume = 0x63f0a50
cell = resume_plt(resume)
check(cell == 0x64ee178, cell)
targets = {
    0x14cb6b0: (64, 0x14c5450, 0x63fa378),
    0x14cb810: (64, 0x14c55a0, 0x63fa2b8),
    0x29e5210: (584, 0x29ee570, None),
    0x29f2690: (584, 0x29ee570, None),
    0x2a01970: (64, 0x29f12b0, 0x6444cd8),
    0x4ecdd30: (64, 0x4e52060, 0x649e568),
}
caller = 0x2a56420
ops = list(decoder.disasm(elf[caller+shift:ends[caller]+shift], caller))
refs = {s: [] for s in targets}
for k, op in enumerate(ops):
    if op.mnemonic == "call" and op.bytes[0] == 0xe8 and op.operands[0].imm in targets:
        check([(i.mnemonic, i.op_str) for i in ops[k-2:k]] ==
              [("mov", "rbx, rax"), ("mov", "rdi, r12")], op.address)
        refs[op.operands[0].imm].append(op.address)
check(refs[0x29e5210] == [0x2a56a57, 0x2a56a95] and refs[0x29f2690] == [0x2a56a6d, 0x2a56a83], refs)
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
names = ["dispose_small", "dispose_large"]
archive_data = b"".join(compiled[n][0] for n in names)
controls = {n: abort[n][0].hex() for n in names}
print("start size raw non_field drop slot resume lsda")
for s, (size, drop, table) in targets.items():
    end = ends[s]
    ident = f"node115-boxed-unwind-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    if table:
        region = sec[".data.rel.ro"]
        check(region["address"] <= table < region["address"]+region["size"]-8, table)
        check(relative[table] == s and relative[table+8] in ends, table)
        accessor = relative[table+8]
        check(elf[accessor+shift:accessor+shift+4] == bytes.fromhex("488d4738"), accessor)
    name = names[int(size == 584)]
    offset = names.index(name)*62
    body, rel = compiled[name]
    dst = elf[s+shift:end+shift]
    check(len(body) == len(dst) == 62 and len(abort[name][0]) == 26, name)
    check(len(abort[name][1]) == 2 and all(r["symbol"] != "_Unwind_Resume" for r in abort[name][1]), name)
    check([(r["offset"], r["kind"], r["width"], r["addend"]) for r in rel] ==
          [(8, 4, 4, -4), (31, 9, 4, -4), (50, 9, 4, -4), (58, 4, 4, -4)], rel)
    check("ops..drop..Drop" in rel[0]["symbol"] and [r["symbol"] for r in rel[1:]] ==
          ["_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"], rel)
    check(all(body[r["offset"]:r["offset"]+4] == bytes(4) for r in rel), "nonzero placeholder")
    expected = [drop, got, got, resume]
    check(drop in ends and slots(dst, s, rel) == expected, s)
    ins = list(decoder.disasm(dst, s))
    check([(i.address-s, i.mnemonic) for i in ins if i.mnemonic in ("call", "jmp")] ==
          [(7, "call"), (29, "jmp"), (48, "call"), (57, "call")], s)
    check([i.operands[1].imm for i in ins if i.op_str.startswith("esi,")] == [size, size], s)
    lsda = contents(image, objsec[".gcc_except_table."+name])
    pos = tables[s]-handlers["address"]
    check(len(lsda) == 12 and gcc[pos:pos+12] == lsda, s)
    decoded = decode_lsda(gcc, tables[s], handlers["address"])
    check([(i["start_offset"], i["byte_length"], i["landing_pad"], i["action"])
           for i in decoded["call_sites"]] == [(7, 5, "0x23", 0), (12, 50, "0x0", 0)], decoded)
    check(any(i.address == s+35 and i.mnemonic == "mov" and i.op_str == "r14, rax" for i in ins), s)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"], result)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        check(compare(body, bad, rel)["relocation_qualified"] == masked, pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    print(hex(s), size, result["raw_equal_bytes"], 46, hex(drop), hex(got), hex(resume), hex(tables[s]))
    records.append(dict(start=s, end=end, source_offset=offset, symbol=name, relocations=rel,
                        comparison=result, edges=expected, jump_slot=cell, table=table, calls=refs[s],
                        lsda=tables[s], exception_bytes=lsda.hex(), sites=decoded["call_sites"],
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-alloc",
                         label=f"Rust Box unwind cleanup at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, LSDA, PLT and allocator slots",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), controls=controls, records=records)),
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
