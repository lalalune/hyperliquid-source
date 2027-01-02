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
build = runpy.run_path(str(here.parent / "RE-005-i3912-vec-vote-rmp/build.py"))["build"]
extract = runpy.run_path(str(here.parent / "RE-001-node115-upper-l1map-drop-variants" / "build.py"))["obj_functions"]
shard = Path("research/byte-windows/action-wire-vec-vote-joins.json")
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
    if not rel:
        raise ValueError('slots requires at least one relocation')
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
    ident = f"node115-vec-vote-joins-{s:x}"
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
                         label=f"VoteGlobal Vec shared map {key}",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=s, end=ends[s], target_body_sha256=sha(dst), evidence=str(evidence),
                         boundary_basis="Complete FDE and compiler function, checked caller and destinations",
                         source=dict(path=str(archive), encoding="binary", offset=offset,
                                     length=len(body), body_sha256=sha(body)),
                         relocations=dict(path=str(evidence), pointer=["records", len(records)-1, "relocations"])))


with tempfile.TemporaryDirectory() as tmp:
    objects = build(tmp)
    funcs, literals, tables = collect(objects)
    def is_shared(r):
        symbol = r["symbol"].removeprefix(".text.")
        return "TaggedSerializer" in symbol and symbol in funcs and len(funcs[symbol][0]) in (344, 345)

    dispatch, = [n for n, (_, rel) in funcs.items() if "VoteGlobalAction" in n and any(map(is_shared, rel))]
    code, rel = funcs[dispatch]
    fields = {r["offset"]: r for r in rel}
    check(fields[40]["symbol"] == ".rodata." + dispatch, dispatch)
    tables_found = []
    for path in objects:
        image = path.read_bytes()
        headers = list(sections(image))
        for hdr in headers:
            if hdr["name"] != ".rela.rodata." + dispatch:
                continue
            entries = list(struct.iter_unpack("<QQq", contents(image, hdr)))
            sym, = [h for h in headers if h["type"] == 2]
            for i, (offset, info, addend) in enumerate(entries):
                section, = struct.unpack_from("<H", image, sym["offset"]+24*(info >> 32)+6)
                check(offset == 4*i and info & 0xffffffff == 2, i)
                check(headers[section]["name"] == ".text." + dispatch, section)
            tables_found.append([a-o for o, _, a in entries])
    starts, = tables_found
    check(len(starts) == 114, "source table")
resume = 0x63f0a50
check(resume_plt(resume) == 0x64ee178, "resume")
lsdas = {int(row["start_va"], 16): int(row["lsda_va"], 16)
         for row in csv.DictReader(fde.decode().splitlines(), delimiter="\t") if row["lsda_va"]}
caller = 0x46bae40
ops = {i.address: i for i in decoder.disasm(data(caller), caller)}
lea = ops[0x46bae65]
base = lea.address+lea.size+lea.disp
check(base == 0x7d71e4 and ops[0x46bae73].op_str == "rdx", base)
src = {i.address: i for i in decoder.disasm(code, 0)}
check(code[:40] == data(caller)[:40] and code[44:53] == data(caller)[44:53], "dispatch prefix")


def walk(instructions, start):
    path = []
    pos = start
    for _ in range(10):
        i = instructions[pos]
        path.append(i)
        if i.mnemonic == "call":
            return path
        if i.mnemonic not in ("add", "lea", "mov", "jmp"):
            break
        pos = i.operands[0].imm if i.mnemonic == "jmp" else pos+i.size
    return []


groups = {}
for idx, begin in enumerate(starts):
    route = walk(src, begin)
    if not route or route[-1].address+1 not in fields:
        continue
    field = fields[route[-1].address+1]
    if not is_shared(field):
        continue
    name = field["symbol"].removeprefix(".text.")
    body, rel = funcs[name]
    start = base+struct.unpack_from("<i", elf, base+4*idx)[0]
    if idx in (19, 20, 21):
        check(ops[start+4].op_str.startswith("r9, [rip"), idx)
        continue
    path = walk(ops, start)
    check(path and field["kind"] == 4, idx)
    check([i.mnemonic for i in path] == [i.mnemonic for i in route], idx)
    check(path[0].op_str == "r14, 8" and path[1].op_str.startswith("rdx, [rip"), idx)
    for left, right in zip(path, route, strict=True):
        if left.mnemonic in ("add", "mov"):
            check(left.bytes == right.bytes, idx)
    key = literals[fields[route[1].address+3]["symbol"]]
    literal = path[1].address+path[1].size+path[1].disp
    check(elf[literal:literal+len(key)] == key and 1 <= len(key) <= 3, idx)
    moves = [i.op_str for i in path if i.mnemonic == "mov"]
    if len(body) == 344:
        check(moves == [f"ecx, {len(key)}", "rdi, rbx", "rsi, rax", "r8, r14"], idx)
    else:
        check(moves == ["rdi, rbx", "rsi, rax", "rcx, r14"], idx)
        check(body[139] == 0xb9 and struct.unpack_from("<I", body, 140)[0] == len(key), idx)
    site = path[-1].address
    s = path[-1].operands[0].imm
    check(ops[site+5].mnemonic == "jmp" and ops[site+5].operands[0].imm == 0x46bd270, site)
    group = groups.setdefault(s, dict(symbol=name, site=site, arms=[]))
    check(group["symbol"] == name and group["site"] == site, idx)
    group["arms"].append(dict(index=idx, key=key.decode(), literal=literal,
                              source=[i.address for i in route], target=[i.address for i in path]))

check(len(groups) == 11 and sum(len(g["arms"]) for g in groups.values()) == 48, "dispatch census")
for s, ctx in sorted(groups.items()):
    name = ctx["symbol"]
    body, rel = funcs[name]
    short = len(body) == 344
    offsets = [117, 150, 199, 245, 290, 332, 340] if short else [116, 151, 200, 246, 290, 333, 341]
    check([r["offset"] for r in rel] == offsets and [r["kind"] for r in rel] == [4, 4, 4, 9, 4, 9, 4], s)
    roles = ["serialize_entry", "serialize_entry", "3end17h", "_rjem_sdallocx",
             "do_reserve_and_handle", "_rjem_sdallocx", "_Unwind_Resume"]
    check(all(role in r["symbol"] for role, r in zip(roles, rel, strict=True)), s)
    edges = slots(data(s), s, rel)
    writer = edges[1]
    check(edges == [0x41b54b0, writer, 0x41abc10, got, 0x43bd910, got, resume], s)
    check(compare(body, data(s), rel)["relocation_qualified"], s)
    for pos in (0, 2):
        x, y = funcs[rel[pos]["symbol"]]
        check(compare(x, data(edges[pos]), y)["relocation_qualified"], s)
    value, fields = funcs[rel[1]["symbol"]]
    match = len(value) == len(data(writer)) and compare(value, data(writer), fields)["relocation_qualified"]
    check(tables[name] == elf[lsdas[s]:lsdas[s]+16], s)
    ctx.update(writer=writer, compiled=len(value), target=len(data(writer)), matched=match,
               lsda=tables[name].hex(), start=s, writer_hash=sha(value))
    keys = "/".join(a["key"] for a in ctx["arms"])
    print(hex(s), keys, hex(writer), len(value), len(data(writer)), match)
    if match:
        register(s, name, keys, edges, ctx)
    else:
        check((s, len(value), len(data(writer))) == (0x4724860, 338, 328), s)
check(len(records) == 10, "count")
print("registered", len(records), len(archive_data),
      sum(r["comparison"]["raw_equal_bytes"] for r in records),
      sum(r["comparison"]["equal_non_relocation_bytes"] for r in records))
files = {archive: archive_data, evidence: encode(dict(target_sha256=sha(elf), dispatcher=dispatch, attempts=list(groups.values()), records=records)),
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
