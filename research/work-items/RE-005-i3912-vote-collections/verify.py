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
shard = Path("research/byte-windows/action-wire-vote-collections.json")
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
    _offs = [r["offset"] for r in rel]
    if len(set(_offs)) != len(_offs):
        raise ValueError('duplicate relocation offset: %r' % (_offs,))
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
        funcs.update(extract(path, "serialize_newtype_variant|VoteGlobalAction|serialize_entry|write_map_len|3end17h"))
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
            if info % 16 == 1 and 0 < j < count and 0 < n <= 21:
                name = image[names+pos:image.index(0, names+pos)].decode()
                start = headers[j][4]+value
                literals[name] = image[start:start+n]
    by_key = {}
    for name, (body, rel) in funcs.items():
        if "TaggedSerializer" in name and "serialize_newtype_variant" in name and len(body) == 320:
            key = literals[rel[2]["symbol"]].decode()
            check(key not in by_key and len(key) == body[145], key)
            by_key[key] = name
    return funcs, by_key, tables, literals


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
    ident = f"node115-vote-collections-{s:x}"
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
    funcs, by_key, tables, _ = collect(runpy.run_path(str(here.parent / "RE-005-i3912-tagged-vote-rmp" / "build.py"))["build"](tmp))
with tempfile.TemporaryDirectory() as tmp:
    secondary, _, _, literals = collect(build(tmp, 3))
dispatch, = [rel for name, (body, rel) in secondary.items()
             if "VoteGlobalAction" in name and len(body) > 2000]
prior = here.parent / "RE-005-i3912-tagged-vote-rmp"

resume = 0x63f0a50
check(resume_plt(resume) == 0x64ee178, "resume")
lsdas = {int(row["start_va"], 16): int(row["lsda_va"], 16)
         for row in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if row["lsda_va"]}
caller = 0x46c3d40
ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
lea = ops[0x46c3d65]
base = lea.address+lea.size+lea.disp
check(base == 0x7d7904 and ops[0x46c3d73].op_str == "rdx", base)
arms = list(csv.DictReader((prior / "arms.tsv").read_text().splitlines(), delimiter="\t"))
arms = [a for a in arms if a["key"] in {"l", "x"}]
print("key index wrapper entry borrowed owned")
for row in arms:
    key, idx = row["key"], int(row["index"])
    s, writer = int(row["wrapper"], 16), int(row["writer"], 16)
    arm = base+struct.unpack_from("<i", elf, base+4*idx)[0]
    site = arm + (9 if idx == 77 else 13)
    setup = [] if idx == 77 else [("add", "r14, 8")]
    setup += [("mov", "rdi, rbx"), ("mov", "rsi, rax"), ("mov", "rdx, r14"),
              ("call", hex(s)), ("jmp", "0x46c6170")]
    check([(i.mnemonic, i.op_str) for i in decoder.disasm(elf[arm+shift:site+10+shift], arm)] == setup, key)
    check(ops[site].operands[0].imm == s, key)
    name = by_key[key]
    body, rel = funcs[name]
    check([(r["offset"], r["kind"]) for r in rel] ==
          [(48, 4), (115, 4), (132, 2), (153, 4), (199, 4), (263, 9), (308, 9), (316, 4)], rel)
    check(all(token in r["symbol"] for token, r in zip(
        ["write_map_len", "serialize_entry", "anon", "serialize_entry", "3end17h",
         "_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume"], rel)), key)
    dst = data(s)
    literal = slots(dst, s, rel)[2]
    check(elf[literal:literal+len(key)] == key.encode() and dst[145] == len(key), key)
    expected = [0x3d4f6d0, 0x41b1ac0, literal, writer, 0x41aba50, got, got, resume]
    check(slots(dst, s, rel) == expected and compare(body, dst, rel)["relocation_qualified"], key)
    check(branches(dst) == [(60, "jne", 205), (127, "jne", 223), (161, "jne", 223),
                            (203, "jmp", 267), (221, "jmp", 267), (247, "je", 267),
                            (252, "je", 267), (292, "je", 312), (297, "je", 312)], key)
    target_table = elf[lsdas[s]:lsdas[s]+20]
    check(target_table.hex() == "ffff010f006a00006a339902009d01a301000000", key)
    check(tables[name].hex() == "ffff010b6a339902009d01a301000000", key)
    for position, dest in [(0, 0x3d4f6d0), (1, 0x41b1ac0), (4, 0x41aba50)]:
        check(dest in ends and rel[position]["symbol"] in funcs, key)
    first, fields = funcs[rel[1]["symbol"]]
    check(compare(first, data(expected[1]), fields)["relocation_qualified"], key)
    positions = [k for k, field in enumerate(dispatch) if literals.get(field["symbol"]) == key.encode()]
    k, = positions
    mid, links = secondary[dispatch[k+1]["symbol"]]
    check(len(mid) == 327 and links[2]["offset"] == 157, key)
    child = links[2]["symbol"]
    value, fields = secondary[child]
    check(len(value) == len(data(writer)) == 278 and
          compare(value, data(writer), fields)["relocation_qualified"], key)
    check([r["offset"] for r in fields] == [50, 79, 128, 144, 194, 215, 268, 274], key)
    label = b"UnvalidatedCollection"
    check(all(literals[fields[j]["symbol"]] == label for j in (2, 4)), key)
    check(elf[0x7d39d4:0x7d39d4+len(label)] == label, key)
    pair = [0x41a3420, 0x419d250] if key == "l" else [0x419dee0, 0x41a6360]
    edges = slots(data(writer), writer, fields)
    check(edges == [0x41c6110, 0x41c6610, 0x7d39d4, pair[0], 0x7d39d4, pair[1],
                    0x6481ff8, 0x64df520], edges)
    for dest in pair:
        window, = [w for w in windows if w["start"] == dest and w["end"] == ends[dest]]
        src = window["source"]
        raw = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+len(data(dest))]
        path = window["relocations"]
        masks = json.loads(Path(path["path"]).read_bytes())
        for token in path["pointer"]:
            masks = masks[token]
        check(sha(raw) == src["body_sha256"] and compare(raw, data(dest), masks)["relocation_qualified"], dest)
    print(key, idx, hex(s), hex(writer), *map(hex, pair))
    register(s, name, key, expected, dict(index=idx, arm=arm, call=site, writer=writer,
             entry_symbol=child, entry_edges=edges, entry_source_sha256=sha(value),
             entry_target_sha256=sha(data(writer)), source_lsda=tables[name].hex(),
             target_lsda=target_table.hex()))
check(len(records) == 2, "coverage")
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
