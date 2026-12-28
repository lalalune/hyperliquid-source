"""RE-001 #3906 / RE-002 #11364. Static reader and paired vault comparisons."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

base = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-vote-maps")/"replay.py"))
msg = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-map-visitors")/"replay.py"))
shared, uc, require = (base[k] for k in ("shared", "uc", "require"))
ranges = base["base"]["ranges"]
references = base["base"]["references"]
MARGIN, DELEGATIONS, TOKEN, VAULT = 0x27969D0, 0x279D230, 0x27ABFE0, 0x372B480
KEY, VALUE, GROW = 0x421A240, 0x3F49400, 0x43BC2F0
READERS = {MARGIN, DELEGATIONS, TOKEN, VAULT}
COLLECT = 0x3CBF2B0, 0x4DBDC20
TREE = 0x3887F40, 0x515D960
SHRINK = 0x456C970, 0x58061C0
SORT = 0x436EDB0, 0x53ECF30
ROLES = {MARGIN: "MarginTableId", DELEGATIONS: "Delegation", TOKEN: "TokenId", VAULT: "VaultUserState",
         KEY: "MapKey", VALUE: "next_value_seed", GROW: "grow_one",
         **dict.fromkeys(TREE, "9from_iter"), **dict.fromkeys(SHRINK, "9shrink_to"),
         **dict.fromkeys(SORT, "insertion_sort_shift_left")}
SLOTS = {
    0x64DF480: (0x6355830, "_rjem_malloc"), 0x64DF490: (0x141E251, "handle_alloc_error"),
    0x64DF498: (0x141E264, "handle_error"), 0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"), 0x64DF520: (0x1681DA0, "panic_const_add_overflow"),
    0x64DF588: (0x635A7A0, "_rjem_realloc"), 0x64E08F8: (0x5C56B60, "parse_str"),
    0x64E56A0: (0x36E7980, "driftsort_main"), 0x64E6698: (GROW, "grow_one"),
    0x64E66C8: (GROW, "grow_one"), 0x64E6748: (0x43BBE90, "grow_one"),
    0x64E6768: (0x43BBF00, "grow_one"), 0x64DFB50: (None, "memcmp"),
    0x64DF508: (None, "memcpy"), 0x64DF568: (None, "memmove")
}


def plan():
    with (HERE/"plan.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    result = {}
    for row in rows:
        a = int(row["start"], 16)
        sites = [tuple(int(x, 16) for x in p.split(":"))
                 for p in row["caller_and_site"].split(",") if p != "-"]
        dest = [int(x, 16) for x in row["destinations"].split(",")]
        result[a] = int(row["bytes"]), row["model"], sites, dest
    require(len(rows) == len(ROLES) and list(result) == sorted(ROLES), "start set")
    with shared["INVENTORY"].open() as f:
        owned = {int(r["start"], 16): int(r["end"], 16) for r in csv.DictReader(f, delimiter="\t")
                 if r["decision"] == "foundation"}
    require(owned.keys() & result.keys() == READERS, "inventory scope")
    require(all(owned[a] == a+result[a][0] for a in READERS), "inventory extent")
    return result


def extract(objects, model, a, n, image, *, symbol_filter=None):
    matches = []
    target = image.body(a, n) if symbol_filter is None else None
    for obj in objects:
        for names, sec, off, size in obj.functions():
            if size != n:
                continue
            code, spans = obj.body(sec, off, size)
            if symbol_filter is not None and symbol_filter not in names:
                continue
            if target is not None and not uc.same_code(code, spans, target):
                continue
            symbol, *aliases = sorted(names)
            fields = [(pos-off, k, j, add) for pos, (k, j, add) in sorted(obj.relocations(sec).items())
                      if off <= pos < off+n]
            require(tuple((i, 4) for i, *_ in fields) == spans, "ELF field widths")
            frame = obj.frame(sec, off)
            section, begin, end, *_ = obj._sites[sec, off]
            extent = len(obj.section(section))
            matches.append(dict(start=a, packet=HERE.name, model=model, symbol=symbol, aliases=aliases, body=code.hex(),
                                relocations=[[i, k] for i, k, _, _ in fields],
                                names=[obj.symbol(j) for _, _, j, _ in fields],
                                addends=[add for _, _, _, add in fields],
                                data=[ranges["constant"](objects, obj, j) for _, k, j, _ in fields if k == 2],
                                fde=[begin, end, extent],
                                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                       for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(len(matches) == 1, f"{model} {a:#x}: expected one full object match, got {len(matches)}")
    return matches[0]


def rebuild(root, image):
    objects = {}
    rows = []
    for a, (n, model, _, _) in plan().items():
        if model not in objects:
            pattern = "jmaps.jmaps.*.rcgu.o" if model == "deps152/jsonmodel" else "map_rows_bin.map_rows.map_rows.*.rcgu.o"
            objects[model] = [uc.Object(p.read_bytes()) for p in sorted((root/model).glob(pattern))]
        rows.append(extract(objects[model], model, a, n, image))
    visitor = next(row for row in rows if row["start"] == VAULT)
    longer = extract(objects[visitor["model"]], visitor["model"], COLLECT[0], 456, image,
                     symbol_filter=visitor["names"][4])
    return dict(target_sha256=uc.SHA256, rows=rows, longer=longer)


def imports(image):
    require(ranges["resume"](image) == 0x63F0A50, "unwind stub")
    section = image.secs[".rela.dyn"]
    at = section["offset"]
    rels = struct.iter_unpack("<QQq", image.data[at:at+section["size"]])
    syms = list(image._symtab(".dynsym", ".dynstr"))
    external = {target: (info & 0xffffffff, add, syms[info >> 32][0])
                for target, info, add in rels if target in SLOTS and SLOTS[target][0] is None}
    for slot, (address, name) in SLOTS.items():
        if address is None:
            require(external[slot] == (6, 0, name), "dynamic binding")
        else:
            require(image.slots.get(slot) == hex(address), "local binding")


def callers(image, specs, md):
    seen = set()
    for a, (_, _, sites, _) in specs.items():
        require(bool(sites) == (a != GROW), "site set")
        for parent, pc in sites:
            require(pc not in seen and parent <= pc <= parent+image.frame(parent)["range"]-5, "caller extent")
            seen.add(pc)
            ins = list(md.disasm_lite(image.body(parent, pc+5-parent), parent))
            require(ins and ins[-1] == (pc, 5, "call", hex(a)), "caller destination")
    require(len(seen) == 14, "site count")


def literal(image, d, data):
    if d in (0x5F7454, 0x79DCE8):
        require(data == [b"duplicate key".hex()], "duplicate key")
        section = ".rodata"
    else:
        require(d in (0x64229E8, 0x647DD08, 0x6484240), "source location")
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs\0"
        require(data == [struct.pack("<QQII", 0, len(path)-1, 570, 9).hex(), path.hex()], "line and column")
        require(image.slots.get(d) == "0x4365e0", "source pointer")
        pos = image._offset(".rodata", 0x4365E0)
        require(image.data[pos:pos+len(path)] == path, "source path")
        section = ".data.rel.ro"
    pos = image._offset(section, d)
    raw = bytes.fromhex(data[0])
    require(image.data[pos:pos+len(raw)] == raw, "target constant")


def place(row, spec, image, md):
    a, raw = row["start"], bytearray.fromhex(row["body"])
    n, model, _, dest = spec
    require(len(raw) == n and row["packet"] == HERE.name and row["model"] == model, "model extent")
    symbols = [row["symbol"], *row["aliases"]]
    require(len(set(symbols)) == len(symbols) == (2 if a in SORT else 1), "compiler aliases")
    require(all(ROLES[a] in s for s in symbols), "compiler role")
    if a in READERS:
        require("visit_map" in symbols[0] and "StrRead" in symbols[0], "visitor role")
    begin, end, limit = row["fde"]
    require(0 <= begin < end <= limit and end-begin == 16+len(bytes.fromhex(row["frame"]["cfa"])),
            "compiler FDE extent")
    data = iter(row["data"])
    for (i, kind), sym, add, d in zip(row["relocations"], row["names"], row["addends"], dest, strict=True):
        require(raw[i:i+4] == bytes(4) and add == -4, "field addend")
        if kind == 2:
            require("anon." in sym, "constant symbol")
            literal(image, d, next(data))
        elif kind == 4:
            require(raw[i-1] in (0xE8, 0xE9), "branch opcode")
            require(d == 0x63F0A50 if sym == "_Unwind_Resume" else d in image.fdes, "helper destination")
        else:
            require(kind == 9 and SLOTS[d][1] in sym, "slot binding")
        struct.pack_into("<i", raw, i, d+add-(a+i))
    require(next(data, None) is None, "unused constant")
    require(raw == image.body(a, n), "placed code")
    refs = references(md, bytes(raw), a)
    require(list(refs.items()) == [(i, d) for (i, _), d in zip(row["relocations"], dest, strict=True)],
            "instruction fields")
    return sha256(raw).hexdigest()


def path_checks(rows, image, md):
    # Compare the constructors independently of whether the Rust visitor
    # calling each constructor placed exactly.
    pairs = [base["pair"](image, md, *pair) for pair in (COLLECT, TREE, SHRINK, SORT)]
    ctor = pairs[0]
    changes = {int(k, 16): tuple(int(d, 16) for d in v)
               for k, v in ctor["destinations"].items() if v[0] != v[1]}
    require(changes == {0xDC: TREE, 0x111: SHRINK, 0x169: SORT}, "constructor helpers")
    require(ctor["size"] == 450 and len(image.frame(COLLECT[0])["lsda"]) == 26, "constructor extent")
    require(ctor["destinations"]["0x17f"] == ["0x64e8240"]*2 and
            image.slots.get(0x64E8240) == "0x36ff570", "large sort slot")
    for left, right in (TREE, SHRINK, SORT):
        require(rows[left] == dict(rows[right], start=left), "helper specialization")
    for tree, sort in zip(TREE, SORT):
        require(rows[tree]["names"][4] == rows[sort]["symbol"], "tree sort alias")
    require(rows[VAULT]["names"][1:3] == [rows[KEY]["symbol"], rows[VALUE]["symbol"]], "vault decoders")
    require("from_unique_rows" in rows[VAULT]["names"][4], "vault collector")

    def instructions(a):
        body = image.body(a, image.frame(a)["range"])
        return {pc-a: (op, args) for pc, _, op, args in md.disasm_lite(body, a)}

    def check(a, expected):
        ops = instructions(a)
        require(all(ops.get(k) == v for k, v in expected.items()), f"row path {a:#x}")

    check(GROW, {0xD: ("lea", "rax, [rsi + rsi]"), 0x11: ("cmp", "rax, 5"),
                 0x15: ("mov", "r14d, 4"), 0x1B: ("cmovae", "r14, rax"),
                 0x26: ("mov", "r8d, 8"), 0x2C: ("mov", "r9d, 0x48"), 0x35: ("call", "0x43bd550")})
    for a, scale, index, store, grow, collect, target in (
            (VAULT, 0x4C, "r14", "qword ptr [rax + rcx*8], rbp", 0x1A3, 0x1DF, COLLECT[0]),
            (msg["VAULT"], 0xA8, "rbx", "byte ptr [rax + rcx*8], r12b", 0x32A, 0x361, COLLECT[1])):
        check(a, {scale: ("lea", f"rcx, [{index} + {index}*8]"), scale+4: ("mov", store),
                  collect-1: ("call", hex(target))})
        refs = references(md, image.body(a, image.frame(a)["range"]), a)
        require(refs[grow] == 0x64E66C8 and refs[collect] == target, "vault references")
    for a in COLLECT:
        check(a, {0x23: ("cmp", "r12, 2"), 0x27: ("jae", hex(a+0x152)),
                  0x49: ("movdqu", "xmm0, xmmword ptr [rcx]"),
                  0x4D: ("movdqu", "xmm1, xmmword ptr [rcx + 0x48]"),
                  0x52: ("pcmpeqb", "xmm1, xmm0"), 0x56: ("movd", "xmm0, dword ptr [rcx + 0x10]"),
                  0x5B: ("movd", "xmm2, dword ptr [rcx + 0x58]"), 0x60: ("add", "rcx, 0x48"),
                  0x64: ("pcmpeqb", "xmm2, xmm0"), 0x68: ("pand", "xmm2, xmm1"),
                  0x6C: ("pmovmskb", "edx, xmm2"), 0x70: ("cmp", "edx, 0xffff"),
                  0x76: ("jne", hex(a+0x40)), 0xAF: ("cmp", "r12, 0x40"),
                  0xB3: ("jbe", hex(a+0xF1)), 0x152: ("cmp", "r12, 0x15"),
                  0x156: ("jae", hex(a+0x172))})
    return pairs


def control(row, rows, image, md):
    """Keep the longer Rust constructor as a negative with its own unwind fields."""
    code = bytes.fromhex(row["body"])
    require(len(code) == 456 and row["symbol"] == rows[VAULT]["names"][4], "constructor control")
    require(row["names"][1:4] == [rows[TREE[0]]["symbol"], rows[SHRINK[0]]["symbol"],
                                  rows[SORT[0]]["aliases"][0]], "constructor callees")
    require(row["relocations"] == [[163, 9], [220, 4], [273, 4], [367, 4], [389, 9], [444, 9], [452, 4]]
            and row["addends"] == [-4]*7, "constructor control fields")
    frame = shared["decode"](row["frame"])
    require(shared["ledger"].frame_digest(frame) == row["record"], "constructor frame")
    require(uc.differences(frame, image.frame(COLLECT[0])) == ["range", "cfa", "lsda"], "constructor delta")
    # Compare local branch targets by instruction index. Skip only the seven
    # external operands here. This diagnostic earns no code or frame credit.
    observed = image.body(COLLECT[0], 450)
    target_fields = references(md, observed, COLLECT[0])

    def sequence(raw, fields):
        ins = list(md.disasm(raw, 0))
        positions = {op.address: i for i, op in enumerate(ins)}
        require(sum(op.size for op in ins) == len(raw), "constructor decoding")
        for op in ins:
            if op.address+op.size-4 in fields:
                require(op.mnemonic == "call", "constructor external call")
                operand = "indirect" if "[rip" in op.op_str else "direct"
            elif op.group(cs.CS_GRP_JUMP):
                operand = positions[op.operands[0].imm]
            else:
                operand = op.op_str
            yield op.address, op.mnemonic, operand, op.size

    moves = []
    for left, right in zip(sequence(code, dict(row["relocations"])), sequence(observed, target_fields), strict=True):
        require(left[2] == right[2], "constructor operands")
        if left[1] != right[1]:
            require((left[1], right[1]) in (("movdqa", "movaps"), ("movdqu", "movups"))
                    and left[3] == right[3]+1, "constructor moves")
            moves.append([left[0], right[0], left[1], right[1], left[2]])
    require(len(moves) == 6, "constructor move count")
    return moves


def negative(image):
    previous = json.loads((msg["HERE"]/"records.json").read_bytes())
    require(previous["target_sha256"] == uc.SHA256, "previous target")
    row = previous["staged"][0]
    a = msg["VAULT"]
    raw, delta = msg["place"](row, a, image, msg["resume"](image))
    require(not uc.differences(shared["decode"](row["frame"]), image.frame(a)), "MessagePack frame")
    require([i for i, _, _ in delta] == [203, 221, 457, 475], "MessagePack spills")
    return dict(start=hex(a), placed_sha256=sha256(raw).hexdigest(), differences=delta)


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    specs = plan()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    callers(image, specs, md)
    imports(image)
    sizes = {a: v[0] for a, v in specs.items()}
    ledger = shared["check"](doc["rows"], image, sizes)
    rows = {r["start"]: r for r in doc["rows"]}
    counts = Counter(k for row in rows.values() for _, k in row["relocations"])
    require(counts == {2: 8, 4: 53, 9: 48}, "field counts")
    hashes = {hex(a): place(row, specs[a], image, md) for a, row in rows.items()}
    return dict(placed_sha256=hashes, pairs=path_checks(rows, image, md), messagepack=negative(image),
                longer_moves=control(doc["longer"], rows, image, md)), ledger


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing needs compiler objects")
    image = uc.load_target()
    records = HERE/"records.json"
    doc = rebuild(args.objects, image) if args.objects else json.loads(records.read_bytes())
    summary, ledger = compare(doc, image)
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"placements.json", json.dumps(summary, indent=2)+"\n"),
                       (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved records", "match this packet.")
    for row in doc["rows"]:
        print(hex(row["start"]), row["model"], row["frame"]["range"], "bytes, unwind equal,",
              len(row["relocations"]), "fields")
    print("13 complete symbols, 5679 placed bytes, 109 fields, 4 Foundation readers.")
    print("Vault MessagePack visitor excluded. Differences", summary["messagepack"]["differences"])


if __name__ == "__main__":
    check_manifest()
    main()
