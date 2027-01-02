"""Rebuild Rust VoteGlobal map serializers from source and verify complete node115 FDEs."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

import capstone


sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
build = runpy.run_path(str(here.parent / "RE-005-i3912-tagged-vote-rmp/build.py"))["build"]
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/action-wire-shared-vote-keys.json")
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
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()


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


def collect(objects):
    funcs, literals, tables = {}, {}, {}
    for path in objects:
        image = path.read_bytes()
        funcs.update(extract(path, "VoteGlobalAction|serialize_newtype_variant|serialize_entry|write_map_len|3end17h"))
        for section in sections(image):
            name = section["name"]
            if name.startswith(".rodata."):
                literals[name] = contents(image, section)
            if name.startswith(".gcc_except_table."):
                tables[name.removeprefix(".gcc_except_table.")] = contents(image, section)
        # Promoted constants are STT_OBJECT rather than section references.
        off, = struct.unpack_from("<Q", image, 40)
        count, = struct.unpack_from("<H", image, 60)
        headers = [struct.unpack_from("<IIQQQQIIQQ", image, off+64*i) for i in range(count)]
        sym = next(h for h in headers if h[1] == 2)
        names = headers[sym[6]][4]
        for pos, info, _, j, value, n in struct.iter_unpack("<IBBHQQ", image[sym[4]:sym[4]+sym[5]]):
            if info % 16 == 1 and 0 < j < count and 0 < n <= 3:
                name = image[names+pos:image.index(0, names+pos)].decode()
                start = headers[j][4]+value
                literals[name] = image[start:start+n]
    return funcs, literals, tables


def data(s):
    return elf[s+shift:ends[s]+shift]


def branches(body):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected = [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-shared-vote-keys-{s:x}"
    check(not any(w["start"] < ends[s] and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(all(r["width"] == 4 and r["addend"] == -4 and body[r["offset"]:r["offset"]+4] == bytes(4)
              for r in rel), rel)
    check(slots(dst, s, rel) == expected, key)
    result = compare(body, dst, rel)
    check(result["relocation_qualified"] and branches(body) == branches(dst), key)
    for pos in range(len(dst)):
        bad = bytearray(dst)
        bad[pos] ^= 1
        masked = any(r["offset"] <= pos < r["offset"]+4 for r in rel)
        check(compare(body, bad, rel)["relocation_qualified"] == masked, pos)
        check(not masked or slots(bad, s, rel) != expected, pos)
    offset = len(archive_data)
    archive_data.extend(body)
    records.append(dict(start=s, end=ends[s], source_offset=offset, symbol=name, relocations=rel,
                        key=key, comparison=result, edges=expected, context=context, branches=branches(dst),
                        source_body_sha256=sha(body), target_body_sha256=sha(dst)))
    selected.append(dict(id=ident, target="node115", component="action-wire", dependency="vendored-crates",
                         label=f"VoteGlobal {key} MessagePack " + ("entry" if len(body) == 268 else "tagged map"),
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


with tempfile.TemporaryDirectory() as tmp:
    funcs, literals, tables = collect(build(tmp))
resume = 0x63f0a50
check(resume_plt(resume) == 0x64ee178, "resume")
lsdas = {int(row["start_va"], 16): int(row["lsda_va"], 16)
         for row in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if row["lsda_va"]}
caller = 0x46c3d40
ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
lea = ops[0x46c3d65]
base = lea.address+lea.size+lea.disp
check(base == 0x7d7904 and ops[0x46c3d73].op_str == "rdx", base)
dispatch, = [(b, r) for n, (b, r) in funcs.items() if "VoteGlobalAction" in n and len(b) > 2000]
code, fields = dispatch
pairs = [
    ("iii", "ppp", 102, 109, 0x4726aa0, 0x41b4fd0),
    ("xx", "ww", 71, 70, 0x471e980, 0x41b5fb0),
    ("n", "p", 12, 14, 0x47249c0, 0x41b8a00),
]


def arm(index, key):
    start = base + struct.unpack_from("<i", elf, base+4*index)[0]
    add, load = ops[start], ops[start+4]
    check((add.mnemonic, add.op_str) == ("add", "r14, 8"), index)
    check(load.mnemonic == "lea" and load.op_str.startswith("rdx, [rip"), start)
    literal = start+11+load.disp
    check(elf[literal:literal+len(key)] == key.encode(), key)
    return start, literal


print("keys indices wrapper writer writer_length source_jump target_jump")
for key, alias, index1, index2, s, writer in pairs:
    start, literal = arm(index1, key)
    other, second = arm(index2, alias)
    join = start+11
    jump = ops[other+11]
    check(jump.mnemonic == "jmp" and jump.operands[0].imm == join, alias)
    check([(i.mnemonic, i.op_str) for i in decoder.disasm(elf[join+shift:join+shift+19], join)] == [
        ("mov", "rdi, rbx"), ("mov", "rsi, rax"), ("mov", "rcx, r14"),
        ("call", hex(s)), ("jmp", "0x46c6170")], key)
    # Locate the same join independently in the unlinked Rust dispatcher.
    a, = [r["offset"] for r in fields if literals.get(r["symbol"]) == alias.encode()
          and code[r["offset"]+4] == 0xe9]
    dest = a+9+struct.unpack_from("<i", code, a+5)[0]
    main, = [r for r in fields if r["offset"] == dest-4]
    check(literals[main["symbol"]] == key.encode(), key)
    check(code[dest:dest+10] == elf[join+shift:join+shift+10], key)
    call, = [r for r in fields if r["offset"] == dest+10 and r["kind"] == 4]
    name = call["symbol"].removeprefix(".text.")
    body, rel = funcs[name]
    check("TaggedSerializer" in name and len(body) == 325, key)
    check([(r["offset"], r["kind"]) for r in rel] ==
          [(52, 4), (123, 4), (157, 4), (203, 4), (267, 9), (313, 9), (321, 4)], key)
    check(all(token in r["symbol"] for token, r in zip(
        ["write_map_len", "serialize_entry", "serialize_entry", "3end17h",
         "_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"], rel)), key)
    check(body[145] == 0xb9 and struct.unpack_from("<I", body, 146)[0] == len(key) == len(alias), key)
    for j, address in [(1, 0x41b1ac0), (2, writer)]:
        value, masks = funcs[rel[j]["symbol"]]
        check(compare(value, data(address), masks)["relocation_qualified"], address)
    check(tables[name].hex() == "ffff010b722f9e0200a101a401000000", name)
    check(elf[lsdas[s]:lsdas[s]+20].hex() == "ffff010f00720000722f9e0200a101a401000000", key)
    if key == "n":
        # Another one-byte wrapper also passes a body-only test. Its entry does not.
        alternate, = [other for symbol, (candidate, other) in funcs.items()
                      if "TaggedSerializer" in symbol and len(candidate) == 325 and symbol != name
                      and compare(candidate, data(s), other)["relocation_qualified"]]
        check(len(funcs[alternate[2]["symbol"]][0]) == 661 and len(value) == 631, key)
    expected = [0x3d4f6d0, 0x41b1ac0, writer, 0x41aba50, got, got, resume]
    print(key+"/"+alias, (index1, index2), hex(s), hex(writer), len(value), hex(a+4), hex(jump.address))
    register(s, name, key+"/"+alias, expected, dict(indices=[index1, index2], starts=[start, other],
             literals=[literal, second], join=join, site=join+9, writer=writer,
             writer_hash=sha(value), source_join=dest, source_jump=a+4))
check(len(records) == 3, "count")
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), records=records)),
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
        check(unchanged(file, data), file)
