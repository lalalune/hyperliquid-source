"""RE-009 #3923. Compare two ABCI MessagePack success-reply writers with Linux node #115.

Default: re-read the captured ELF and replay the archived object evidence.
--build: also rebuild twice, test the Rust model and rebuild four controls.
--write: regenerate evidence from fresh builds. No captured code runs.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from packet_files import compiler_shard  # noqa: E402
import unwind_compare_115 as uw
from byte_progress import compare, digest, require
from reply_dispatch import (ARMS, ARRAY, FALLIBLE, LITERALS, MAP, OWNED, RESERVE, SITES, TEXT,
                            body, decode, inspect, operands, read)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = "x86_64-unknown-linux-gnu"
FLAGS = "-Csave-temps -Csymbol-mangling-version=v0"
SHARD = ROOT / "research/byte-windows/abci-reply-payload-rmp.json"
WRITER = {OWNED: "alloc::vec::Vec<u8>", FALLIBLE: "&mut rmp_serde::encode::FallibleWriter"}
PAYLOADS = (
    "OrderData", "CancelData", "H160", "alloc::vec::Vec<u64>", "TwapOrder", "TwapCancel",
    "TrailingStop", "Address", "u64", "u64", "bool", "H256", "alloc::vec::Vec<alloc::string::String>",
    "reply_probe::reply::Delayed",
)
CONTROLS = {
    "same_address_type": ("CreateSubAccount(Address)", "CreateSubAccount(H160)"),
    "single_bool_key": ("black_box(buffered::<Other> as *const ());\n"
                        "    black_box(rmp_serde::to_vec::<Other> as *const ());", ""),
    "wrong_key": ('tag = "type"', 'tag = "kind"'),
    "swap_variants": ("Token(u64),\n        Spot(u64),", "Spot(u64),\n        Token(u64),"),
}


def signature(va, outer=False):
    enum = "envelope::Response" if outer else "reply::Inner"
    return (f"<reply_probe::{enum} as serde_core::ser::Serialize>::serialize::<"
            f"&mut rmp_serde::encode::Serializer<{WRITER[va]}>>")


def signatures(va):
    """Expected semantic type for each of the 31 distinct direct destinations."""
    writer = WRITER[va]
    names = {TEXT[va]: f"rmp::encode::str::write_str::<{writer}>"}
    if va == OWNED:
        names[RESERVE] = "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>"
    else:
        names[MAP] = f"rmp::encode::write_map_len::<{writer}>"
        names[ARRAY] = f"rmp::encode::write_array_len::<{writer}>"
    for (_, _, owned, fallible), value in zip(ARMS[:-1], PAYLOADS, strict=True):
        if value[0].isupper():
            value = "reply_probe::exchange::" + value
        names[owned if va == OWNED else fallible] = (
            f"<rmp_serde::encode::Compound<{writer}, rmp_serde::config::DefaultConfig> "
            f"as serde_core::ser::SerializeStruct>::serialize_field::<{value}>")
    return names


def frame(value):
    return {key: value[key].hex() if isinstance(value[key], bytes) else value[key] for key in uw.FIELDS}


def model(name, function, detailed):
    obj, sec, off, n = function
    code = obj.section(sec)
    require(off == 0 and n == len(code) and obj.section_name(sec) in (".text." + name, ".text.unlikely." + name), "STT_FUNC extent")
    obj_frame = obj.frame(sec, off)
    require(obj_frame and obj_frame["range"] == n, "object FDE")
    refs, fields, table = {}, [], []
    for pos, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        sym = obj.symbol(idx)
        row = dict(offset=pos, width=4, kind=kind, addend=add)
        if detailed:
            row["symbol"] = sym
        fields.append(row)
        if not detailed or kind != 2 or sym in refs:
            continue
        _, typ, section, at, size = obj.syms[idx]
        raw = obj.section(section)
        require(add == -4 and obj.section_name(section).startswith(".rodata"), "local data RELA")
        if sym == ".rodata." + name:
            require(raw == bytes(60) and not table, "object jump table storage")
            for slot, (k, ref, a) in sorted(obj.relocations(section).items()):
                require(obj.symbol(ref) == name and obj.syms[ref][2] == sec, "table section owner")
                table.append(dict(offset=slot, kind=k, addend=a))
            refs[sym] = "table"
        else:
            require(not obj.relocations(section), "literal contains links")
            require(typ in (1, 3) and at + size <= len(raw), "literal extent")
            # In particular, type/data/spot may have three STT_OBJECTs in one section.
            refs[sym] = (raw[at:at+size] if typ == 1 else raw).decode("ascii")
    return code, dict(symbol=name, frame=frame(obj_frame), relocations=fields, data=refs, table=table)


def extract(folder, control=False):
    """Select by actual monomorphization, not by body length or similarity."""
    functions = {}
    for path in sorted(folder.glob("reply_probe-*.rcgu.o")):
        if ".no-opt." in path.name or ".lto." in path.name:
            continue
        obj = uw.Object(path.read_bytes())
        for names, sec, off, n in obj.functions():
            for sym in names:
                functions.setdefault(sym, []).append((obj, sec, off, n))
    symbols = [s for s in functions if s.startswith("_R")]
    result = subprocess.run(["c++filt"], input="\n".join(symbols) + "\n", text=True, capture_output=True, check=True)
    names = {sym: re.sub(r"\[[0-9a-f]{8,}\]", "", nm)
             for sym, nm in zip(symbols, result.stdout.splitlines(), strict=True)}
    built = {}
    for va in SITES:
        inner, = [s for s in names if names[s] == signature(va)]
        fun, = functions[inner]
        code, meta = model(inner, fun, True)
        meta["name"] = names[inner]
        built[va] = code, meta
        if control:
            continue
        outer, = [s for s in names if names[s] == signature(va, True)]
        calls = {m["symbol"] for m in meta["relocations"] if m["kind"] == 4}
        expected = {v: k for k, v in signatures(va).items()}
        require({names[s] for s in calls} == set(expected) and len(calls) == len(expected), "callee set")
        context = {expected[names[s]]: s for s in calls}
        context[SITES[va][2]] = outer
        for dest, sym in sorted(context.items()):
            fn, = functions[sym]
            raw, info = model(sym, fn, False)
            info["name"] = names[sym]
            if sym == outer:
                obj, sec, _, _ = fn
                edge, = [at for at, (k, idx, a) in obj.relocations(sec).items()
                         if (k, a, obj.symbol(idx)) == (4, -4, inner)]
                info["inner_call_field"] = edge
            built[dest] = raw, info
    return built


def compile_probe(change=None, tests=False):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        base = Path(tmp)
        crate = base / "probe"
        shutil.copytree(HERE / "probe", crate, ignore=shutil.ignore_patterns("target"))
        if change:
            old, new = CONTROLS[change]
            path = crate / "src/main.rs"
            text = path.read_text(encoding="utf-8")
            require(text.count(old) == 1, "source control anchor")
            path.write_text(text.replace(old, new), encoding="utf-8")
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(base / "target"),
                   RUSTFLAGS=FLAGS, RUST_TEST_THREADS="1", CARGO_NET_OFFLINE="true", RAYON_NUM_THREADS="1")
        args = ["--locked", "--offline", "--release", "--target", TARGET, "-j1", "--quiet"]
        subprocess.run(["cargo", "+1.95.0", "build", *args], cwd=crate, env=env, check=True)
        result = extract(base / "target" / TARGET / "release/deps", bool(change))
        if tests:
            subprocess.run(["cargo", "+1.95.0", "test", *args], cwd=crate, env=env, check=True)
        return result


def load_node():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "node #115 SHA-256")
    node = uw.Image(raw)
    s = node.secs[".eh_frame_hdr"]
    hdr = read(node, ".eh_frame_hdr", s["address"], s["size"])
    require(hdr[:4] == bytes([1, 0x1b, 3, 0x3b]), "FDE index encoding")
    count, = struct.unpack_from("<I", hdr, 8)
    wanted = set(SITES)
    for va in SITES:
        wanted.update(signatures(va))
        wanted.add(SITES[va][2])
    base = s["address"]
    indexed = [(base + k, base + v) for k, v in struct.iter_unpack("<ii", hdr[12:12+count*8])
               if base + k in wanted]
    require(indexed == [(va, node.fdes[va]["fde"]) for va in sorted(wanted)], "FDE index")
    return node


def check_table(va, table, raw):
    # ELF PC32 addend includes the field's offset within the table. The #115
    # dispatch adds the signed word to the table base, not to that word's VA.
    base = SITES[va][1]
    require(len(table) == 15 and len(raw) == 60, "table extent")
    entries = []
    for n, row in enumerate(table):
        pos = 4 * n
        require(row["kind"] == 2 and row["offset"] == pos, "table PC32 field")
        target = base + struct.unpack_from("<i", raw, pos)[0]
        require(va + row["addend"] - pos == target and va <= target < va + SITES[va][0],
                "table arm")
        entries.append(target)
    require(len(set(entries)) == 15, "distinct arms")
    return entries


def check_fields(va, src, meta, native, decoded, helpers):
    n, table, *_ = SITES[va]
    require(len(src) == len(native) == n, "writer extent")
    refs = meta["relocations"]
    require(len(refs) == len(decoded) == (92 if va == OWNED else 106), "operand count")
    actual, by_symbol = [], {}
    names = signatures(va)
    for row, (at, (kind, dest)) in zip(refs, decoded.items(), strict=True):
        sym = row["symbol"]
        require(row == dict(offset=at, width=4, kind=kind, addend=-4, symbol=sym), "field metadata")
        require(src[at:at+4] == bytes(4), "source RELA storage")
        if kind == 4:
            require(dest in names and helpers[dest][1]["symbol"] == sym and
                    helpers[dest][1]["name"] == names[dest], "callee symbol")
        elif dest == table:
            require(sym == ".rodata." + meta["symbol"] and meta["data"][sym] == "table", "table reference")
        else:
            require(dest in LITERALS and meta["data"].get(sym) == LITERALS[dest], "literal binding")
        require(by_symbol.setdefault(sym, dest) == dest, "ambiguous symbol")
        require(va + at + struct.unpack_from("<i", native, at)[0] - row["addend"] == dest, "displacement")
        actual.append(hex(dest))
    require(set(meta["data"]) == {r["symbol"] for r in refs if r["kind"] == 2}, "unused data")
    metrics = compare(src, native, refs)
    require(metrics["relocation_qualified"], "unmasked text")
    return metrics, actual


def context(node, va, built):
    """Recompare callers and direct destinations in this build, without registering them."""
    raw, meta = built[va]
    native = body(node, va)
    diff = compare(raw, native, meta["relocations"]) if len(raw) == len(native) else None
    same_frame = meta["frame"] == frame(node.frame(va))
    if va not in (MAP, ARRAY, *TEXT.values()):
        require(diff and diff["relocation_qualified"] and same_frame, f"context {va:#x}")
    if va in (MAP, ARRAY):
        require(diff and not diff["relocation_qualified"], "header helper evidence changed")
    return dict(target_bytes=len(native), target_sha256=digest(native), frame_equal=same_frame, comparison=diff)


def caller(node, va, built):
    _, _, parent, site, cmp_at = SITES[va]
    outer, obj = built[parent]
    data = body(node, parent)
    instructions = decode(parent, data)
    require(instructions[cmp_at].bytes == b"\x80\x3e\x0f", "error discriminant")
    insn = instructions[site]
    require(insn.mnemonic == "call" and insn.size == 5 and insn.operands[0].imm == va, "incoming call")
    offset = site + 1 - parent
    require(obj["name"] == signature(va, True) and obj["inner_call_field"] == offset and
            dict(offset=offset, width=4, kind=4, addend=-4) in obj["relocations"] and
            outer[offset-1:offset+4] == b"\xe8\0\0\0\0", "compiler caller")
    return dict(parent=hex(parent), site=hex(site), call=insn.bytes.hex(), tag_15_cmp=hex(cmp_at))


def check_writer(node, va, built):
    src, obj = built[va]
    require(obj["name"] == signature(va), "writer type")
    native = body(node, va)
    actual_frame = node.frame(va)
    require(frame(actual_frame) == obj["frame"] and actual_frame["lsda"] is None and
            actual_frame["personality"] is None, "writer CIE or CFA")
    code = decode(va, native)
    fields = operands(va, code)
    result, destinations = check_fields(va, src, obj, native, fields, built)
    table = SITES[va][1]
    raw = read(node, ".rodata", table, 60)
    entries = check_table(va, obj["table"], raw)
    arms = inspect(node, va, code, entries)
    matches = [a for a, f in node.fdes.items() if f["end"] - a == len(src)]
    hits = [a for a in matches if compare(src, body(node, a), obj["relocations"])["relocation_qualified"]]
    require(hits == [va], "ambiguous body")
    counts = Counter(k for k, _ in fields.values())
    print(f"{va:#x} instructions={len(code)} raw={result['raw_equal_bytes']}/{len(native)} "
          f"stable={result['equal_non_relocation_bytes']}/{result['non_relocation_bytes']} "
          f"PC32={counts[2]} PLT32={counts[4]} arms={len(arms)} FDEs of this length={len(matches)} "
          "qualified=1 unwind=equal")
    return dict(caller=caller(node, va, built), instructions=len(code), target_body_sha256=digest(native),
                comparison=result, destinations=destinations,
                fde=hex(actual_frame["fde"]), cie=hex(actual_frame["cie_va"]),
                table_va=hex(table), table_hex=raw.hex(), arms=arms, same_length_fdes=len(matches),
                qualified=[hex(a) for a in hits])


def pack(built):
    data, rows = bytearray(), {}
    for va, (code, info) in sorted(built.items()):
        rows[hex(va)] = dict(offset=len(data), length=len(code), sha256=digest(code), model=info)
        data += code
    return bytes(data), rows


def unpack(blob, records):
    built, pos = {}, 0
    for addr, rec in records.items():
        length = rec["length"]
        raw = blob[pos:pos+length]
        require(pos == rec["offset"] and len(raw) == length > 0 and digest(raw) == rec["sha256"], "body archive")
        built[int(addr, 16)] = raw, rec["model"]
        pos += length
    require(pos == len(blob), "trailing source bytes")
    return built


def archive_controls(generated):
    blob, rows = bytearray(), {}
    for key, models in generated.items():
        rows[key] = []
        for va, (code, info) in models.items():
            data = {str(r["offset"]): info["data"][r["symbol"]] for r in info["relocations"]
                    if r["kind"] == 2}
            require(all(r["kind"] in (2, 4) and r["addend"] == -4 for r in info["relocations"]),
                    "control field")
            rows[key].append(dict(va=hex(va), offset=len(blob), size=len(code), sha256=digest(code),
                                  fields=[r["offset"] for r in info["relocations"]], data=data))
            blob += code
    return bytes(blob), rows


def check_controls(node, blob, rows):
    pos = 0
    require(list(rows) == list(CONTROLS), "control set")
    source = (HERE / "probe/src/main.rs").read_text(encoding="utf-8")
    for key, cases in rows.items():
        old, new = CONTROLS[key]
        require(source.count(old) == 1, "control anchor")
        summary = []
        for va, row in zip(SITES, cases, strict=True):
            native = body(node, va)
            require(row["va"] == hex(va) and row["offset"] == pos, "control index")
            src = blob[pos:pos+row["size"]]
            pos += len(src)
            require(len(src) == row["size"] and digest(src) == row["sha256"], "control body")
            summary.append(len(src))
            fields = [dict(offset=off, width=4, kind=2 if str(off) in row["data"] else 4, addend=-4)
                      for off in row["fields"]]
            require(all(0 <= f["offset"] <= len(src)-4 and src[f["offset"]:f["offset"]+4] == bytes(4)
                        for f in fields), "control RELA storage")
            row["input_sha256"] = digest(source.replace(old, new).encode())
            row["comparison"] = None
            if key in ("same_address_type", "single_bool_key"):
                require(0 < len(src) < len(native), "expected reduced extent")
                row["rejected_for"] = "extent"
            else:
                result = compare(src, native, fields)
                row["comparison"] = result
                if key == "wrong_key":
                    require(result["relocation_qualified"], "same-length key control changed text")
                    decoded = operands(va, decode(va, native))
                    mismatches = [off for off, (k, addr) in decoded.items()
                                  if k == 2 and addr in LITERALS and row["data"][str(off)] != LITERALS[addr]]
                    require(len(mismatches) == 15 and all(row["data"][str(off)] == "kind" and
                            LITERALS[decoded[off][1]] == "type" for off in mismatches), "wrong key control")
                    row["rejected_for"] = "15 wrong key references"
                else:
                    require(not result["relocation_qualified"], "variant order control")
                    row["rejected_for"] = "non-relocation bytes"
        print("rejected", key, *summary, cases[0]["rejected_for"])
    require(pos == len(blob), "trailing control bytes")


def evidence(node, built, controls, negatives):
    for ref, text in LITERALS.items():
        require(read(node, ".rodata", ref, len(text)) == text.encode(), "target literal")
    payload, rows, windows = bytearray(), [], []
    path = str(HERE.relative_to(ROOT))
    records_path = path + "/records.json"
    for va in SITES:
        code, meta = built[va]
        details = check_writer(node, va, built)
        label = "ABCI rmp-serde success reply {type, data}, " + ("Vec<u8>" if va == OWNED else "FallibleWriter")
        windows.append(dict(id=f"node115-abci-reply-payload-{va:x}", component="abci", target="node115",
                            start=va, end=va+len(code), label=label, evidence=records_path,
                            source_kind="rustc 1.95.0 ThinLTO unplaced Rust function section",
                            target_body_sha256=details["target_body_sha256"],
                            boundary_basis="Complete indexed #115 FDE and STT_FUNC, envelope caller, 15-arm CFG, CIE and CFA",
                            source=dict(path=path+"/bodies.bin", encoding="binary", offset=len(payload),
                                        length=len(code), body_sha256=digest(code)),
                            relocations=dict(path=records_path, pointer=["records", len(rows), "relocations"])))
        rows.append(dict(start=va, end=va+len(code), source_offset=len(payload), source_body_sha256=digest(code),
                         **meta, **details))
        payload += code
    ctx = {k: v for k, v in built.items() if k not in SITES}
    context_bytes, context_info = pack(ctx)
    needed = set()
    for va in SITES:
        needed.update(signatures(va))
        needed.add(SITES[va][2])
    require(set(ctx) == needed, "helper inventory")
    for k, row in context_info.items():
        row.update(context(node, int(k, 16), built))
    qualified = [k for k, v in context_info.items() if v["comparison"] and v["comparison"]["relocation_qualified"]]
    print("uncredited context", len(qualified), "of", len(needed), "qualified, unmatched",
          *(k for k in context_info if k not in qualified))
    check_controls(node, controls, negatives)
    inputs = ["probe/Cargo.toml", "probe/Cargo.lock", "probe/src/main.rs", "probe/src/tests.rs"]
    doc = dict(target_sha256=SHA, rustc="1.95.0", target=TARGET, rustflags=FLAGS,
               inputs={f: digest((HERE / f).read_bytes()) for f in inputs}, records=rows,
               context=context_info, controls=negatives)
    return bytes(payload), context_bytes, doc, dict(schema_version=1, windows=windows)


def stored(doc, raw, helpers):
    built = unpack(helpers, doc["context"])
    require([r["start"] for r in doc["records"]] == list(SITES), "writer order")
    pos = 0
    for row in doc["records"]:
        va = row["start"]
        require(row["source_offset"] == pos and va not in built, "writer storage")
        n = SITES[va][0]
        src = raw[pos:pos+n]
        require(len(src) == n and digest(src) == row["source_body_sha256"], "writer hash")
        keys = ("symbol", "frame", "relocations", "data", "table", "name")
        built[va] = src, {k: row[k] for k in keys}
        pos += n
    require(pos == len(raw), "trailing writer bytes")
    return built


def encoded(obj):
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode()


def verify(build, write):
    print("RE-009 #3923 Linux node #115", SHA, flush=True)
    node = load_node()
    writers, helpers, proof, negatives = [HERE / f for f in
                                          ("bodies.bin", "context.bin", "records.json", "controls.bin")]
    if build or write:
        version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
        require("commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc revision")
        built = compile_probe(tests=True)
        require(built == compile_probe(), "independent build disagreement")
        print("two clean builds agree on both writers and context", flush=True)
        controls, rows = archive_controls({k: compile_probe(k) for k in CONTROLS})
    else:
        doc = json.loads(proof.read_bytes())
        built = stored(doc, writers.read_bytes(), helpers.read_bytes())
        controls, rows = negatives.read_bytes(), doc["controls"]
    raw, aux, record, shard = evidence(node, built, controls, rows)
    for path, output in ((writers, raw), (helpers, aux), (negatives, controls),
                         (proof, encoded(record)), (SHARD, encoded(shard))):
        if write:
            require(not path.is_symlink(), "refuse symlink output")
            path.write_bytes(output)
        current = encoded(compiler_shard(path, HERE.name)) if path == SHARD else path.read_bytes()
        require(current == output, f"evidence mismatch: {path.name}")
        print(digest(output), path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    verify(args.build, args.write)
