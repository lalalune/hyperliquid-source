"""RE-009 #3923: recover the r writers from the ABCI BolePool paths, static only."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
sys.path[:0] = ["tools", str(ITEMS/"RE-009-node115-abci-checkpoint-execution")]
from packet_files import compiler_shard  # noqa: E402
from verify import Target, compare, operands, require, sha
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = Path("research/byte-windows/abci-reserves.json")
ITER = ITEMS/"RE-009-node115-abci-rmp-pairs/iter.rs"
SIZE = 797
SEQUENCES = {
    0x2227510: ("RE-002-i3929-l1map-rmp-sequences", 0x2bbdba0, 0x2bbe3a0),
    0x5283960: ("RE-002-node115-p19-l1map-rmp-encoders", 0x5a09b00, 0x5a09530),
}
RMP = ITEMS/"RE-002-node115-rmp-encode-link"
ROWS = ITEMS/"RE-002-node115-part-vendored-crates-14-reserve-rmp"
PARENTS = {
    0x2bbec80: (0x27610b0, 0x27613bc, 0x282ffe0, 0x5f66cc),
    0x5a0a380: (0x5674790, 0x5674ac1, 0x5678e40, 0x928f85),
}


def roles(map_len, array_len, u, p, t, string, marker, uint, seq, grow, reserve):
    key = (string, "write_str")
    flag = (marker, "marker_to_u8")
    return [(map_len, "write_map_len"), (array_len, "write_array_len"), (u, b"u"), key,
            flag, (p, b"p"), key, (uint, "write_uint"), (t, b"t"), key,
            (seq, "collect_seq"), (grow, "finish_grow"), flag, (reserve, "do_reserve_and_handle")]


BINDINGS = {
    0x2bbec80: roles(0x25e7670, 0x25e7940, 0x60cb1b, 0x60d2b8, 0x60c480, 0x25e8750,
                     0x25eab50, 0x25e9c70, 0x2227510, 0x231dc90, 0x231e050),
    0x5a0a380: roles(0x57ce100, 0x57ceba0, 0x93a41b, 0x93a6fe, 0x93a3e7, 0x57cf860,
                     0x57d0b20, 0x57d00b0, 0x5283960, 0x5963650, 0x5963a10),
}


def stage(folder, mode):
    shutil.copyfile(ITER, folder/"iter.rs")
    shutil.copyfile(HERE/"main.rs", folder/"main.rs")
    src = (HERE/"model.rs").read_text(encoding="utf-8")
    if mode == "keys":
        # A rotated spelling has the exact same instructions and literal lengths.
        for field, key in (("u", "p"), ("p", "t"), ("t", "u")):
            typ = {"u":"Flag", "p":"FpDecimal", "t":"L1Map"}[field]
            decl = f"pub {field}: {typ}"
            require(src.count(decl) == 1, decl)
            src = src.replace(decl, f'#[serde(rename = "{key}")] {decl}')
    elif mode == "bool":
        src = src.replace("Flag(u8)", "Flag(bool)").replace("Self(u8::from(b))", "Self(b)")
        src = src.replace("self.0 == 0", "!self.0")
    elif mode == "transparent":
        src = src.replace("pub struct FpDecimal(", "#[serde(transparent)] pub struct FpDecimal(")
    (folder/"model.rs").write_text(src, encoding="utf-8")
    vendor = Path("src/node-runtime/vendor/rmp-serde-1.3.0")
    shutil.copytree(vendor/"src", folder/"rmp/src")
    shutil.copyfile(vendor/"README.md", folder/"rmp/README.md")
    file = folder/"rmp/src/encode.rs"
    file.write_text(file.read_text(encoding="utf-8").replace("\nstruct FallibleWriter(", "\npub struct FallibleWriter("), encoding="utf-8")
    lib = folder/"rmplib/src"
    shutil.copytree("src/node115-db/vendor/rmp-0.8.14/src", lib)
    shutil.copyfile("src/node115-db/vendor/rmp-0.8.14/README.md", lib.parent/"README.md")
    if mode == "unmodified":
        return
    # Outline the published marker conversion per writer. This keeps the
    # call when its argument is a known true marker. The callee itself
    # must equal all 78 bytes in #115, with no relocation fields.
    file = lib/"marker.rs"
    marker = file.read_text(encoding="utf-8")
    require(marker.count("#[inline]\n    pub fn to_u8") == 1, "marker conversion")
    file.write_text(marker.replace("#[inline]\n    pub fn to_u8", "#[inline(always)]\n    pub fn to_u8"), encoding="utf-8")
    file = lib/"encode/mod.rs"
    data = file.read_text(encoding="utf-8")
    require(data.count("wr.write_u8(marker.to_u8())") == 1, "write_marker")
    data = data.replace("wr.write_u8(marker.to_u8())", "wr.write_u8(marker_to_u8::<W>(marker))")
    file.write_text(data + """
#[inline(never)]
fn marker_to_u8<W: RmpWrite>(marker: Marker) -> u8 {
    marker.to_u8()
}
""", encoding="utf-8")


def function(obj, sec, offset, size):
    code, spans = obj.body(sec, offset, size)
    require(code == obj.section(sec) and offset == 0, "complete compiler function")
    fields = []
    for k, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        literal = None
        if kind == 2:
            _, _, i, pos, length = obj.syms[idx]
            if obj.section_name(i).startswith(".rodata."):
                data = obj.section(i)
                literal = data[pos:pos+length] if length else data[pos:]
        fields.append((dict(offset=k, width=4, kind=kind, addend=add), obj.symbol(idx), literal))
    require(tuple((row["offset"], 4) for row, *_ in fields) == spans, "unexpected relocation")
    return code, fields


def build(work, mode):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        stage(d, mode)
        subprocess.run(["bash", HERE/"build.sh", work, mode], cwd=d, check=True, stdout=subprocess.PIPE)
        funcs = {}
        for path in sorted(d.glob("out.out.*.rcgu.o")):
            obj = uw.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    funcs[name] = (obj, sec, off, size)
        name, = [n for n in funcs if "8ReservesNt" in n and "9serialize" in n and "14FallibleWriter" in n]
        obj, sec, off, size = funcs[name]
        code, fields = function(*funcs[name])
        direct = {sym:function(*funcs[sym]) for row, sym, _ in fields if row["kind"] == 4}
        return name, code, fields, direct, obj.frame(sec, off)


def refs(t, va, body=None):
    if body is None:
        body = t.body(va)
    return operands(t.disassemble(va, body), va, va+len(body))


def parent(t, va):
    outer, site, adapter, key = PARENTS[va]
    addr = BINDINGS[va][3][0]
    caller = t.body(outer)
    fields = refs(t, outer, caller)
    require(fields[site+1-outer][1] == adapter and t.read(site-12, 4) == bytes.fromhex("498d5558"),
            "BolePool +0x58")
    body = t.body(adapter)
    links = refs(t, adapter, body)
    require(len(body) == 92 and [v for _,v in links.values()] == [key, addr, va], "field edges")
    require(t.read(key, 1) == b"r" and links[0x3d][0].mnemonic == "jmp", "field key or jump")
    return dict(bole_pool=hex(outer), call=hex(site), offset=0x58, outer_sha256=sha(caller),
                adapter=hex(adapter), adapter_sha256=sha(body), key_address=hex(key),
                string_writer=hex(addr), jump=hex(adapter+0x3c))


def check_archive(t, folder, va, needle):
    # Start from the original compiler body including every relocation,
    # even when an earlier registration also placed part of the body.
    doc = json.loads((folder/"records.json").read_bytes())
    require(doc["target_sha256"] == SHA, "archive target")
    record, = [r for r in doc["records"] if r["start"] == va]
    raw = t.body(va)
    if "models" in doc:
        model = doc["models"][record["model"]]
        symbol, offset = model["symbol"], model["offset"]
        fields = [dict(offset=k, width=4, kind=kind, addend=a) for k,kind,a,_ in model["fields"]]
    else:
        symbol, offset, fields = record["symbol"], record["source_offset"], record["relocations"]
    require(needle in symbol and record["end"]-va == len(raw), needle)
    src = (folder/"bodies.bin").read_bytes()[offset:offset+len(raw)]
    if "models" not in doc:
        require(sha(src) == record["source_body_sha256"], needle)
    else:
        require(sha((folder/"bodies.bin").read_bytes()) == doc["bodies_sha256"], "sequence archive")
    score = compare(src, raw, fields)
    require(score["relocation_qualified"], needle)
    return dict(packet=folder.name, symbol=symbol, offset=offset, source_sha256=sha(src),
                target_sha256=sha(raw), bytes=len(raw), fixed=score["non_relocation_bytes"])


def check_seq(t, dest, array):
    packet, value, buffered = SEQUENCES[dest]
    entry = check_archive(t, ITEMS/packet, dest, "collect_seq")
    calls = [v for i,v in refs(t, dest).values() if i.mnemonic == "call"]
    require(calls[0] == array and calls.count(value) == 1 and calls.count(buffered) == 1, "row writers")
    instructions = t.disassemble(dest, t.body(dest))
    stride = [i.address for i in instructions if i.mnemonic == "lea" and i.op_str == "rax, [rbx + 0xb8]"]
    member = [i.address for i in instructions if i.mnemonic == "lea" and i.op_str == "r12, [rbx + 8]"]
    require(len(stride) == 1 and len(member) == 2, "pair stride and value offset")
    entry["layout"] = dict(stride_site=hex(stride[0]), value_sites=list(map(hex, member)))
    entry["values"] = {hex(v):check_archive(t, ROWS, v, "Reserve$GT$9serialize") for v in (value, buffered)}
    return entry


def check_rmp(t, dest, needle):
    doc = json.loads((RMP/"linked-comparison.json").read_bytes())
    require(doc["target_sha256"] == SHA, "encoder target")
    row, = [r for r in doc["records"] if r["id"].endswith(f"-{dest:x}")]
    pos = row["offset"]
    linked = (RMP/"linked-code.bin").read_bytes()[pos:pos+row["length"]]
    require(needle in row["symbol"] and linked == t.body(dest) and sha(linked) == row["sha256"],
            "encoder bytes")
    for field in row["fields"]:
        k = field["offset"]
        require(struct.unpack_from("<i", linked, k)[0] + dest + k + 4 == field["destination"],
                "encoder operands")
    return dict(packet=RMP.name, id=row["id"], linked_sha256=sha(linked), fields=len(row["fields"]))


def helper(t, dest, role, model, array):
    code, fields = model
    raw = t.body(dest)
    result = dict(role=role, source_length=len(code), target_length=len(raw),
                  source_sha256=sha(code), target_sha256=sha(raw))
    if len(code) == len(raw):
        result["comparison"] = compare(code, raw, [r for r, *_ in fields])
        require(result["comparison"]["relocation_qualified"], role)
    if role == "marker_to_u8":
        require(code == raw and len(code) == 78 and not fields, "marker")
    elif role == "collect_seq":
        result["archive"] = check_seq(t, dest, array)
    elif role.startswith("write_"):
        result["archive"] = check_rmp(t, dest, role)
    else:
        require("comparison" in result, role)
    return result


def validate(t, image, va, model, peers, hits):
    name, code, fields, direct, frame = model
    target = t.body(va)
    rel = [r for r, *_ in fields]
    score = compare(code, target, rel)
    require(score["relocation_qualified"] and len(code) == SIZE, hex(va))
    native = image.frame(va)
    require(uw.cause(frame, native) in ("equal","padding") and native["lsda"] is None,
            f"frame comparison {uw.differences(frame, native)}")
    edges = refs(t, va)
    require(set(edges) == {r["offset"] for r in rel}, "complete external operands")
    links, seen, helpers, placed = [], {}, {}, bytearray(code)
    masks = {}
    for (row, sym, literal), (dest, role) in zip(fields, BINDINGS[va], strict=True):
        k = row["offset"]
        op, found = edges[k]
        require(found == dest and code[k:k+4] == bytes(4) and row["addend"] == -4, sym)
        require(seen.setdefault(sym, dest) == dest, "inconsistent binding")
        link = dict(site=hex(op.address), symbol=sym, destination=hex(dest))
        if isinstance(role, bytes):
            require(row["kind"] == 2 and op.mnemonic == "lea" and literal == role == t.read(dest,1), "literal")
            link["literal"] = role.decode()
        else:
            require(row["kind"] == 4 and op.mnemonic == "call" and role in sym, role)
            if dest not in helpers:
                helpers[dest] = helper(t, dest, role, direct[sym], BINDINGS[va][1][0])
        links.append(link)
        struct.pack_into("<i", placed, k, dest-va-k-4)
        masks.update({i:(k,dest) for i in range(k,k+4)})
    require(placed == target, "binding placement")
    for pos in range(SIZE):
        bad = bytearray(target)
        bad[pos] ^= 1
        matched = compare(code, bad, rel)["relocation_qualified"]
        if pos in masks:
            k, dest = masks[pos]
            require(matched and refs(t, va, bad)[k][1] != dest, "redirect")
        else:
            require(not matched, "fixed mutation")
    context = parent(t, va)
    print(hex(va), "r", context["jump"], "bytes", SIZE, "raw", score["raw_equal_bytes"],
          "fixed", score["non_relocation_bytes"], "placed", len(placed), "unwind", uw.cause(frame,native))
    print("helpers source/target", [f"{v:#x} {h['source_length']}/{h['target_length']}"
                                    for v,h in helpers.items()])
    return dict(start=va, end=va+SIZE, fde=hex(t.fdes[va]["fde"]), parent=context, source_symbol=name, source_offset=0,
                source_body_sha256=sha(code), target_body_sha256=sha(target), comparison=score,
                relocations=rel, bindings=links, helpers={hex(k):v for k,v in helpers.items()},
                source_frame=frame, target_frame=native, peers=peers, hits=hits)


def shard(records):
    rows = []
    packet = ITEMS/HERE.name
    for i, r in enumerate(records):
        va = r["start"]
        rows.append(dict(id=f"node115-abci-reserves-{va:x}", component="exchange", target="node115",
                         label="BolePool.r Reserves::serialize, optional u, unsigned p and t pair sequence",
                         start=va, end=va+SIZE, target_body_sha256=r["target_body_sha256"],
                         source_kind="rustc 1.95.0 ThinLTO unplaced STT_FUNC",
                         boundary_basis="Complete compiler function and target FDE, BolePool caller, keys, sequence and unwind",
                         source=dict(path=str(packet/"bodies.bin"), encoding="binary", offset=0, length=SIZE,
                                     body_sha256=r["source_body_sha256"]),
                         evidence=str(packet/"census.json"),
                         relocations=dict(path=str(packet/"census.json"), pointer=["records",i,"relocations"])))
    return dict(schema_version=1, windows=rows)


def stable(data):
    # A single serde_core v0 crate disambiguator varies across build roots.
    # Keep its name, trait path and all other crates exact. Repeated uses
    # must agree, including both collect_seq references.
    symbols = {}
    return re.sub(rb"\.llvm\.[0-9]+|anon\.[0-9a-f]{32}|Cs[0-9A-Za-z]+(?=_10serde_core3ser)",
                  lambda m:symbols.setdefault(m[0], f"@{len(symbols)}".encode()), data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("work", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, "node #115")
    image = uw.Image(t.data, uw.TARGET_NAMES)
    print("node #115", SHA)
    model = build(args.work, "test")
    require(model == build(args.work, "repeat"), "repeat build")
    source, fields = model[1], model[2]
    peers = [v for v, f in t.fdes.items() if f["end"]-v == SIZE]
    rel = [r for r, *_ in fields]
    hits = [v for v in peers if compare(source, t.body(v), rel)["relocation_qualified"]]
    print("equal-size peers", len(peers), "matches", list(map(hex,hits)))
    require(hits == list(PARENTS), "unexpected copies")
    records = [validate(t, image, va, model, len(peers), hits) for va in PARENTS]
    controls = {}
    for mode in ("keys", "bool", "transparent", "unmodified"):
        _, code, alternate, _, _ = build(args.work, mode)
        entry = dict(length=len(code), sha256=sha(code))
        if mode == "keys":
            keys = [lit for r,_,lit in alternate if r["kind"] == 2]
            require(code == source and keys == [b"p", b"t", b"u"], "key rotation")
            require(all(lit != t.read(dest,1) for va in PARENTS
                        for lit,(dest,_) in zip(keys, [BINDINGS[va][i] for i in (2,5,8)], strict=True)),
                    "wrong literals undetected")
            entry["rejected_keys"] = b"".join(keys).decode()
        else:
            require(len(code) != SIZE, mode)
        controls[mode] = entry
        print(mode, entry)
    doc = dict(target_sha256=SHA, records=records, controls=controls, iterator_sha256=sha(ITER.read_bytes()),
               locks={n:sha((ITEMS/n/"harness/Cargo.lock").read_bytes()) for n in
                      ("RE-002-node115-trading-state-encoders", "RE-010-node115-l1-shared-hash-byte-matches")})
    for path, content in [
        (HERE/"bodies.bin", source),
        (HERE/"census.json", json.dumps(doc, indent=2, default=bytes.hex).encode()+b"\n"),
        (SHARD, json.dumps(shard(records), separators=(",", ":")).encode()+b"\n"),
    ]:
        if args.write:
            path.write_bytes(content)
        if path == SHARD:
            require(compiler_shard(path, HERE.name) == json.loads(content), str(path))
            continue
        expected = path.read_bytes()
        require(stable(expected) == stable(content) if path.name == "census.json" else expected == content,
                str(path))
    print("PASS two builds, three Rust tests, four controls, 1594 mutations, 28 bindings")


if __name__ == "__main__":
    main()
