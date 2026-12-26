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

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/foundation-optional-capacity.json")
index = Path("research/byte-windows.json")
evidence = here / "records.json"
archive = here / "bodies.bin"
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


EXPECTED_OFFLINE_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ python3 research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py --generate', '(each build uses fresh CARGO_TARGET_DIR prefixes; work/l1md-c and work/l1md-d did not exist before)', '$ L1MAPDROP_TARGET=work/l1md-c python3 research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py --build 2>&1 | grep -v Compiling', '    Finished `release` profile [optimized] target(s) in 31.51s', '    Finished `release` profile [optimized] target(s) in 31.56s', 'bodies 256 bytes 10420 sha256 76fcfe4d0c0cadce57ec56d20da73f152f902c6deb3359c5bf0bc68141acca64', '$ sha256sum research/work-items/RE-001-node115-upper-l1map-drop-variants/bodies.bin', '76fcfe4d0c0cadce57ec56d20da73f152f902c6deb3359c5bf0bc68141acca64  research/work-items/RE-001-node115-upper-l1map-drop-variants/bodies.bin', '$ L1MAPDROP_TARGET=work/l1md-d python3 research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py --build 2>&1 | grep -v Compiling', '    Finished `release` profile [optimized] target(s) in 28.66s', '    Finished `release` profile [optimized] target(s) in 30.11s', 'bodies 256 bytes 10420 sha256 76fcfe4d0c0cadce57ec56d20da73f152f902c6deb3359c5bf0bc68141acca64', '$ sha256sum research/work-items/RE-001-node115-upper-l1map-drop-variants/bodies.bin', '76fcfe4d0c0cadce57ec56d20da73f152f902c6deb3359c5bf0bc68141acca64  research/work-items/RE-001-node115-upper-l1map-drop-variants/bodies.bin', '$ python3 research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py --register', '{', ' "windows": 222,', ' "bytes": 9131,', ' "raw_equal_bytes": 7516,', ' "row_sizes": [', '  12,', '  16,', '  20,', '  21,', '  22,', '  24,', '  32,', '  33,', '  48,', '  56,', '  62,', '  64,', '  72,', '  96,', '  112', ' ],', ' "compiled_bodies": 256,', ' "rejected_on_destination": 0,', ' "tail_call_fields": 222,', ' "tail_call_distinct_destinations": 37,', ' "tail_call_destinations_registered": 222,', ' "tail_call_destinations_registered_btree_label": 222', '}', '$ per-record classes (codegen-units profile of the matching body, row size, destination classes)', 'windows by codegen_units {16: 208, 1: 14}', 'windows by row size [(12, 6), (16, 47), (20, 13), (21, 7), (22, 2), (24, 24), (32, 34), (33, 6), (48, 31), (56, 23), (62, 1), (64, 4), (72, 17), (96, 6), (112, 1)]', "destination classes {'None': 222, 'True': 222}", "tail-call callee windows 37 [('node115-rsc-392cc20', 3), ('node115-rsc-392d320', 1), ('node115-rsc-392e1f0', 1), ('node115-rsc-392ea10', 6), ('node115-rsc-39310d0', 6), ('node115-rsc-3931e80', 6), ('node115-rsc-3932310', 5), ('node115-rsc-3932fd0', 5), ('node115-rsc-3933a30', 6), ('node115-rsc-3933d10', 2), ('node115-rsc-3935670', 2), ('node115-rsc-3936850', 4), ('node115-rsc-3937960', 2), ('node115-rsc-3938130', 2), ('node115-rsc-52431f0', 16), ('node115-rsc-5243a40', 1), ('node115-rsc-5243f10', 4), ('node115-rsc-5244c40', 11), ('node115-rsc-5245d40', 2), ('node115-rsc-5246190', 19), ('node115-rsc-5246ec0', 9), ('node115-rsc-5247710', 13), ('node115-rsc-52489e0', 10), ('node115-rsc-524a160', 5), ('node115-rsc-524a4c0', 6), ('node115-rsc-524b280', 7), ('node115-rsc-524b910', 4), ('node115-rsc-524bc60', 1), ('node115-rsc-524d1a0', 6), ('node115-rsc-524f5c0', 4), ('node115-rsc-524fc70', 4), ('node115-rsc-5250130', 1), ('node115-rust-vendor-w5-rust-alloc-392f260', 3), ('node115-rust-vendor-w5-rust-alloc-39340c0', 7), ('node115-rust-vendor-w5-rust-alloc-52448f0', 22), ('node115-rust-vendor-w5-rust-alloc-5247df0', 12), ('node115-rust-vendor-w5-rust-alloc-524c850', 4)]", 'records with raw_equal true 0', '$ overlaps.py', '(overlaps.py printed nothing above: no overlapping node115 windows)', '$ python3 -m unittest tests/test_upper_l1map_drop_variants_115.py', '....', '----------------------------------------------------------------------', 'Ran 4 tests in 1.967s', '', 'OK', '', '== 2026-12-17 shard restore ==', 'Commit 9a64b87d36 (packet RE-001-node115-foundation-l1map-drop-variants) wrote its windows to the same shard file research/byte-windows/foundation-l1map-drop-variants.json with the same id prefix, which removed the 222 windows of this packet from the registry. build.py now uses shard foundation-upper-l1map-drop-variants.json and id prefix node115-upper-l1mapdrop-.', '$ python3 research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py --match --register', '{', ' "windows": 130,', ' "bytes": 5343,', ' "raw_equal_bytes": 4417,', ' "row_sizes": [', '  12,', '  16,', '  20,', '  21,', '  22,', '  24,', '  32,', '  48,', '  56,', '  62,', '  64,', '  72', ' ],', ' "compiled_bodies": 256,', ' "rejected_on_destination": 0,', ' "tail_call_fields": 130,', ' "tail_call_distinct_destinations": 23,', ' "tail_call_destinations_registered": 130,', ' "tail_call_destinations_registered_btree_label": 130', '}', '$ census of the earlier 222 records (previous windows.json) against the current registry', 'earlier records 222 restored 130 now registered elsewhere or dropped 92', "49 ('node115-fdup', 'RE-001-i3906-foundation-l1map-drops-wave1')", "37 ('node115-fdup', 'RE-002-node115-elf-rmp-message-readers')", "6 ('elf-rmp-message-readers', 'RE-002-node115-elf-rmp-message-readers')", '$ overlaps.py', '(overlaps.py printed nothing above: no overlapping node115 windows)', '$ python3 -m unittest tests/test_upper_l1map_drop_variants_115.py', '....', '----------------------------------------------------------------------', 'Ran 4 tests in 2.765s', '', 'OK']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()

def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def compile_drops(*flags):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=2", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        *flags, str(here / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*.rcgu.o")
        return extract(obj, "drop_in_place.*probe[.][.]")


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
check(len(targets) == 3 and sorted(set(targets)) == targets, "cohort")
refs = {s: [] for s in targets}
# Prefilter direct calls, then decode from the enclosing FDE start.
for start, end in sorted(ends.items()):
    buf = elf[start+shift:end+shift]
    j = buf.find(b"\xe8")
    while 0 <= j <= len(buf)-5:
        site = start+j
        dest = site+5+struct.unpack_from("<i", buf, j+1)[0]
        if dest in refs:
            prev = None
            for ins in decoder.disasm(buf, start):
                if ins.address >= site:
                    if ins.address == site and ins.mnemonic == "call" and ins.size == 5:
                        check(prev and prev.mnemonic in ("lea", "mov") and prev.op_str.startswith("rdi, "), site)
                        refs[dest].append(dict(caller=start, site=site, argument=prev.mnemonic+" "+prev.op_str))
                    break
                prev = ins
        j = buf.find(b"\xe8", j+1)


def build(*flags):
    result = {}
    for name, (body, fields) in compile_drops(*flags).items():
        key = name.split("probe..")[1].split("$")[0]
        check(key not in result, name)
        result[key] = (name, body, fields)
    check(set(result) == {"Single", "Three"}, "probe inventory")
    return result


def inspect_body(key, body, fields):
    ins = list(decoder.disasm(body, 0))
    transfers = [i for i in ins if i.mnemonic in ("call", "jmp")]
    count = 3 if key == "Three" else 1
    check(len(fields) == len(transfers) == count and ins[-1].mnemonic == "ret"
          and ins[-1].address+1 == len(body), key)
    check([i.mnemonic for i in transfers] == ["call"]*(count-1)+["jmp"], key)
    branches = []
    start = 0
    for jump, field in zip(transfers, fields):
        check(field == dict(offset=jump.address+jump.disp_offset, width=4, kind=9,
                            symbol="_rjem_sdallocx", addend=-4), field)
        check(jump.operands[0].mem.base == capstone.x86.X86_REG_RIP and
              jump.disp_size == 4 and jump.disp == 0, key)
        block = [i for i in ins if start <= i.address < jump.address]
        skips = [i for i in block if i.mnemonic in ("je", "jo", "jae")]
        expected = ["jo", "jae"] if jump.mnemonic == "jmp" else ["je"]
        check([i.mnemonic for i in skips] == expected, key)
        start = jump.address+jump.size
        for skip in skips:
            check(skip.size == 2 and skip.operands[0].imm == start, key)
            branches.append([skip.address, start])
    return branches



def decode(start):
    return list(decoder.disasm(elf[start+shift:ends[start]+shift], start))


def layout(slot):
    ro = sec[".data.rel.ro"]
    off = slot-ro["address"]
    check(0 <= off <= ro["size"]-40, slot)
    return struct.unpack_from("<QQ", elf, ro["offset"]+off+8)


roots = {0x3d13630: 0x64778b8, 0x46eeae0: 0x6494050}
for start, slot in roots.items():
    check(relative[slot] == start and layout(slot) == (48, 8), slot)
    check((relative[slot+24], relative[slot+32]) == (0x46716c0, 0x4671660), slot)
visitor = decode(0x46716c0)
# Record the five (field address, descriptor) pairs stored in consecutive stack slots.
pairs = []
registers = {"rdi": 0}
for ins in visitor:
    if ins.mnemonic == "lea" and ins.op_str.startswith("rcx, "):
        mem = ins.operands[1].mem
        if mem.base == capstone.x86.X86_REG_RIP:
            registers["rcx"] = ins.address+ins.size+mem.disp
        elif mem.base == capstone.x86.X86_REG_RDI:
            registers["rcx"] = registers["rdi"]+mem.disp
    if ins.mnemonic == "add" and ins.op_str.startswith("rdi, "):
        registers["rdi"] += ins.operands[1].imm
    if ins.mnemonic == "mov" and ins.op_str.startswith("qword ptr [rsp + "):
        dest, source = ins.operands
        if dest.mem.disp <= 80:
            check(dest.mem.disp == 8*(len(pairs)+1), ins.address)
            pairs.append(registers[ins.reg_name(source.reg)])
check(pairs == [42, 0x6491508, 0, 0x6491530, 16, 0x648f7e8, 40, 0x648f630, 41, 0x648f630], pairs)
children = [dict(offset=o, descriptor=d, size=layout(d)[0], align=layout(d)[1])
            for o, d in zip(pairs[::2], pairs[1::2])]
check([layout(d) for d in pairs[1::2]] == [(1, 1), (16, 8), (24, 8), (1, 1), (1, 1)], children)
child = pairs[5]
check(relative[child] == 0x46ea240 and relative[child+24] == 0x4514670, child)
visit = decode(relative[child+24])
check([(i.mnemonic, i.op_str) for i in visit[2:5]] ==
      [("xor", "ecx, ecx"), ("cmp", "rcx, qword ptr [rdi]"), ("jno", "0x4514699")], child)
check([x["argument"] for x in refs[0x51c44d0]] ==
      [f"lea rdi, [rsp + {v:#x}]" for v in (528, 496, 512)], "stack callers")
objects = build()
plain = build("--cfg", "plain")
text = build("--cfg", "text")
fast = build("-C", "opt-level=3")
blob = bytearray()
offsets, controls = {}, {}
for key, (_, body, fields) in sorted(objects.items()):
    offsets[key] = len(blob)
    blob.extend(body)
    check(text[key][1:] == (body, fields), key)
    controls[key] = {}
    for label, variant, guard in [("plain", plain, "je"), ("level3", fast, "jle")]:
        _, alt, rel = variant[key]
        ins = list(decoder.disasm(alt, 0))
        check(len(alt) == len(body)-5 and [i.mnemonic for i in ins if i.mnemonic.startswith("j")][-2]
              == guard, key)
        controls[key][label] = dict(code=alt.hex(), fields=rel)
    controls[key]["text_sha256"] = sha(text[key][1])
windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
print("start layout bytes raw non_field slots skips calls")
for s in targets:
    end = ends[s]
    ident = f"node115-optional-capacity-{s:x}"
    check(not any(w["start"] < end and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    dst = elf[s+shift:end+shift]
    (key, (name, body, rel)), = [(k, v) for k, v in objects.items() if len(v[1]) == len(dst)]
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and slots(dst, s, rel) == [got]*len(rel), hex(s))
    branches = inspect_body(key, body, rel)
    for pos, _ in branches:
        bad = bytearray(dst)
        bad[pos+1] ^= 1
        check(not compare(body, bad, rel)["relocation_qualified"], "skip control")
    for field in rel:
        bad = bytearray(dst)
        bad[field["offset"]] ^= 1
        check(compare(body, bad, rel)["relocation_qualified"]
              and slots(bad, s, rel).count(got) == len(rel)-1, "slot control")
    check(bool(refs[s]) != (s in roots), hex(s))
    print(hex(s), key, len(body), result["raw_equal_bytes"], len(body)-4*len(rel),
          len(rel), len(branches), len(refs[s]))
    records.append(dict(start=s, end=end, layout=key, symbol=name, source_offset=offsets[key],
                        descriptor=roots.get(s), calls=refs[s], skips=branches, relocations=rel, comparison=result,
                        allocator_slot=got, source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core" if (name.startswith("_ZN4core3ptr") and "drop_in_place" in name) or name.startswith("_RINvNtC#4core3ptr13drop_in_place") else "rust-alloc",
                         label=f"Rust {key} optional buffer drop at {s:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=end, target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE, compiler symbol, checked skip branches and allocator slot",
                         source=dict(path=str(archive), encoding="binary", offset=offsets[key],
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))
files = {archive: bytes(blob), evidence: encode(dict(target_sha256=sha(elf), children=children, controls=controls, records=records)),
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
