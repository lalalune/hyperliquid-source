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

from build import build

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry
from elf_index import sections
from packet_files import unchanged


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/action-wire-vec-vote-rmp.json")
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


def slots(body, s, rel):
    for r in rel:
        if isinstance(r["offset"], bool):
            raise ValueError('relocation offset must be int, not bool: %r' % (r,))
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
        funcs.update(extract(path, "serialize_newtype_variant|serialize_entry|write_map_len|3end17h"))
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
    by_key = {}
    for name, (body, rel) in funcs.items():
        if "TaggedSerializer" in name and "serialize_newtype_variant" in name and len(body) == 338:
            key = literals[rel[1]["symbol"]].decode()
            check(key not in by_key and len(key) == body[139], key)
            by_key[key] = name
    return funcs, by_key, tables


def data(s):
    return elf[s+shift:ends[s]+shift]


def branches(body):
    return [(i.address, i.mnemonic, i.operands[0].imm) for i in decoder.disasm(body, 0)
            if i.mnemonic.startswith("j")]


windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]
records, selected, attempts = [], [], []
archive_data = bytearray()


def register(s, name, key, expected, context):
    body, rel = funcs[name]
    dst = data(s)
    ident = f"node115-vec-vote-rmp-{s:x}"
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
                         label=f"VoteGlobal {key} Vec MessagePack " + ("entry" if len(body) == 268 else "tagged map"),
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


with tempfile.TemporaryDirectory() as tmp:
    funcs, by_key, tables = collect(build(tmp))
resume = 0x63f0a50
check(resume_plt(resume) == 0x64ee178, "resume")
lsdas = {int(row["start_va"], 16): int(row["lsda_va"], 16)
         for row in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if row["lsda_va"]}
caller = 0x46bae40
ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
lea = ops[0x46bae65]
base = lea.address+lea.size+lea.disp
check(base == 0x7d71e4 and ops[0x46bae73].op_str == "rdx", base)
arms = list(csv.DictReader((here / "arms.tsv").read_text().splitlines(), delimiter="\t"))
check(len(arms) == 24 and set(by_key) - {a["key"] for a in arms} == {"h"}, by_key)
print("key index wrapper writer source_len target_len entry_match")
for row in arms:
    key, idx = row["key"], int(row["index"])
    s, writer = int(row["wrapper"], 16), int(row["writer"], 16)
    arm = base+struct.unpack_from("<i", elf, base+4*idx)[0]
    site = arm + (9 if idx == 77 else 13)
    setup = [] if idx == 77 else [("add", "r14, 8")]
    setup += [("mov", "rdi, rbx"), ("mov", "rsi, rax"), ("mov", "rdx, r14"),
              ("call", hex(s)), ("jmp", "0x46bd270")]
    check([(i.mnemonic, i.op_str) for i in decoder.disasm(elf[arm+shift:site+10+shift], arm)] == setup, key)
    check(ops[site].operands[0].imm == s, key)
    name = by_key[key]
    body, rel = funcs[name]
    check([(r["offset"], r["kind"]) for r in rel] ==
          [(107, 4), (126, 2), (147, 4), (196, 4), (242, 9), (284, 4), (326, 9), (334, 4)], rel)
    check(all(token in r["symbol"] for token, r in zip(
        ["serialize_entry", "anon", "serialize_entry", "3end17h", "_rjem_sdallocx",
         "do_reserve_and_handle", "_rjem_sdallocx", "_Unwind_Resume"], rel, strict=True)), key)
    dst = data(s)
    literal = slots(dst, s, rel)[1]
    check(elf[literal:literal+len(key)] == key.encode() and dst[139] == len(key), key)
    check(dst[48:52] == bytes.fromhex("c6040182"), "fixmap")
    expected = [0x41b54b0, literal, writer, 0x41abc10, got, 0x43bd910, got, resume]
    check(slots(dst, s, rel) == expected and compare(body, dst, rel)["relocation_qualified"], key)
    check(branches(dst) == [(28, "je", 258), (121, "jne", 202), (156, "jne", 202),
                            (200, "jmp", 246), (226, "je", 246), (231, "je", 246),
                            (295, "jmp", 34), (310, "je", 330), (315, "je", 330)], key)
    target_table = elf[lsdas[s]:lsdas[s]+16]
    check(target_table == tables[name] == bytes.fromhex("ffff010b6235ac02009701bb01000000"), key)
    for position in (0, 3):
        nested, fields = funcs[rel[position]["symbol"]]
        check(compare(nested, data(expected[position]), fields)["relocation_qualified"], key)
    child = rel[2]["symbol"]
    value, fields = funcs[child]
    match = len(value) == len(data(writer)) and compare(value, data(writer), fields)["relocation_qualified"]
    print(key, idx, hex(s), hex(writer), len(value), len(data(writer)), match)
    context = dict(index=idx, arm=arm, call=site, writer=writer, key=key, start=s,
                   value_len=len(value), target_len=len(data(writer)), value_match=match,
                   source_lsda=tables[name].hex(), target_lsda=target_table.hex())
    attempts.append(context)
    if not match:
        continue
    register(s, name, key, expected, context)
    if key == "jj":
        check([r["offset"] for r in fields] == [48, 81, 129, 185, 258, 264], key)
        check(all(token in field["symbol"] for token, field in zip(
            ["write_str", "write_str", "write_uint", "write_uint", "anon", "panic_const_add_overflow"],
            fields)), key)
        check(fields[0]["symbol"] == fields[1]["symbol"] and fields[2]["symbol"] == fields[3]["symbol"], key)
        labels = {w["start"]: w["label"] for w in windows}
        check("write_str" in labels[0x41c6610] and "write_uint" in labels[0x3d51450], key)
        check("do_reserve_and_handle" in labels[0x43bd910], key)
        check(relative[0x64df520] == 0x1681da0, "overflow")
        loc = relative[0x6481ff8]
        check(elf[loc:loc+80].split(b"\0")[0].endswith(b"rmp-serde/src/encode.rs"), loc)
        register(writer, child, key, [0x41c6610, 0x41c6610, 0x3d51450, 0x3d51450, 0x6481ff8, 0x64df520],
                 dict(caller=s, site=s+146))
check(len(records) == 22 and {a["key"] for a in attempts if not a["value_match"]} ==
      {"x", "l", "JJ"}, "census")
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), attempts=attempts, records=records)),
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
