"""RE-001 #3929. Static #115 comparison of RPC throttle retention in two representations."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

# Reuse ELF and xref checks from the map drop packet.
COMMON = HERE.parent / "RE-001-node115-map-choice-drops/census.py"
shared = runpy.run_path(str(COMMON))
sha, check, rel32, destination, incoming, twins, frame_at = [
    shared[k] for k in ("sha", "check", "rel32", "destination", "incoming", "twins", "frame_at")]
DIGEST = shared["DIGEST"]
HARNESS = ROOT/"research/work-items/RE-001-i3917-bridge-retain-predicates/probe"
CARGO = "cargo +1.95.0 build --release -j4 --locked --offline -p support"
WINDOW_PREFIX = "node115-throttle-retain-"
TREE, FLAT = 0x239be50, 0x24c1e90
REGISTER = [TREE, FLAT]
REMOVE, LEAF, GUARD, DROP = 0x1d5cdd0, 0x1d4a390, 0x24aea60, 0x24716c0
SECONDS, MAXIMUM = 0x458cd8, 0x4679d0
DURATION, TIME_ADD, DAYS, GROW = 0x64e0f70, 0x64e0f78, 0x64e0aa0, 0x64e5118
BASE = "rustc +1.95.0 --edition=2024 -O -Ccodegen-units=16 -Coverflow-checks=yes"
BUILD = BASE + " -Clto=thin -Clinker=true -Csave-temps"
KEYS = BASE + " --crate-type=rlib -Cembed-bitcode=yes"
PANIC, RESUME, ASSERT = 0x64df4c0, 0x63f0a50, 0x64df730
MESSAGE, LOCATION = 0x457ee0, 0x64315c0
GROWTH = HERE.parent / "RE-002-node115-vecdeque-growth-link"


def build(tmp, deps, control=None):
    out = Path(tmp)
    chrono, = deps.glob("libchrono-*.rlib")
    support, = deps.glob("libsupport-*.rlib")
    flags = ["-L", f"dependency={deps}", "--extern", f"chrono={chrono}"]
    subprocess.run(KEYS.split() + flags + [HERE.relative_to(ROOT)/"keys.rs", "--out-dir", tmp],
                   cwd=ROOT, check=True)
    extra = ["--extern", f"keys={out/'libkeys.rlib'}"]
    if control:
        extra.extend(["--cfg", "plain"])
    subprocess.run(BUILD.split() + flags + ["--extern", f"support={support}", HERE.relative_to(ROOT)/"probe.rs",
                   "--out-dir", tmp] + extra, cwd=ROOT, check=True)
    matches = {}
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = path.read_bytes()
        elf = ELFFile(BytesIO(obj))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym.name.startswith("_ZN"):
                if any(key in sym.name for key in ("10retain_mut", "ExtractIf", "18remove_kv_tracking",
                                                   "14remove_leaf_kv", "truncate..Dropper", "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop")):
                    check(sym.name not in matches, "duplicate symbol")
                    matches[sym.name] = obj
    constants = {}
    for path in out.glob("probe.support*.rcgu.o"):
        elf = ELFFile(BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] == 12 and sym.name.startswith("anon.") and isinstance(sym["st_shndx"], int):
                section = elf.get_section(sym["st_shndx"])
                start = sym["st_value"]
                constants[sym.name] = section.data()[start:start+12]
    return matches, constants


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    reloc = elf.get_section_by_name(".rela.eh_frame")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = frame_at(data, frame["fde"])
    if frame["lsda"] is None:
        check(src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 0)
              and src[17:].rstrip(b"\0") == dst[17:].rstrip(b"\0"), "plain CFI")
        return dict(object_frame=src.hex(), target_frame=dst.hex())
    lsda = elf.get_section(refs[off+9])
    check(lsda.name == ".gcc_except_table." + sym.name and
          len(lsda.data()) == {2108:68, 116:24}[sym["st_size"]], "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def location(elf, sym, target, read, dyn):
    # Resolve the Location's absolute pointer through both sets of relocations.
    sec = elf.get_section(sym["st_shndx"])
    payload = sec.data()
    check(len(payload) == 24 and payload == read(target, 24), "Location fields")
    _, length, line, column = struct.unpack("<QQII", payload)
    check((line, column) == (971, 9), "mod.rs coordinates")
    table = elf.get_section_by_name(".rela" + sec.name)
    r, = table.iter_relocations()
    check(r["r_offset"] == 0 and r["r_info_type"] == 1, "absolute path relocation")
    sym = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    off = sym["st_value"] + r["r_addend"]
    path = elf.get_section(sym["st_shndx"]).data()[off:off+length]
    check(path == read(dyn[target], length) and path.endswith(b"/alloc/src/collections/vec_deque/mod.rs"),
          "panic source")
    return dict(location_hex=payload.hex(), path=path.decode(), path_address=dyn[target])


def analyze(data, objects, constants):
    _, frames = eh_frame_records(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]

    def read(va, size):
        offset, = node.address_offsets(va)
        return data[offset:offset+size]

    dyn = {a: v for a, typ, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if typ == 8}

    got = {PANIC:0x1680cab, ASSERT:0x1680e60, GROW:0x5962770,
           DURATION:0x15ed960, TIME_ADD:0x162a9a0, DAYS:0x16290d0}
    names = {PANIC:"panic_in_cleanup", ASSERT:"5panic", GROW:"grow_one",
             DURATION:"duration_from_seconds", TIME_ADD:"overflowing_add_signed", DAYS:"add_days"}
    prior = json.loads((GROWTH/"linked-comparison.json").read_bytes())
    check(prior["target_sha256"] == DIGEST, "growth digest")
    grow, = [r for r in prior["records"] if r["id"] == "node115-coll-w12-5962770"]
    start, size = grow["offset"], grow["length"]
    candidate = (GROWTH/"linked-code.bin").read_bytes()[start:start+size]
    check(sha(candidate) == grow["sha256"] and candidate == read(dyn[GROW], size)
          and size == index[dyn[GROW]]["end"] - dyn[GROW] == 100
          and candidate[38:50] == bytes.fromhex("41b80800000041b928000000")
          and rel32(candidate, dyn[GROW], 54) == grow["binding"] == 0x5963650, "growth specialization")
    check(all(dyn[a] == dst for a, dst in got.items()), "GOT bindings")
    stub = read(RESUME, 6)
    slot = rel32(stub, RESUME, 2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")


    predicate = [SECONDS, DURATION, TIME_ADD, DAYS, MAXIMUM+4, MAXIMUM+8, MAXIMUM, GROW]
    second = predicate[:3] + predicate[4:7] + predicate[3:]
    slots = {
        TREE: predicate + [REMOVE],
        REMOVE: [LEAF, LEAF],
        FLAT: predicate + second + [DROP, DROP, DROP, MESSAGE, LOCATION, ASSERT, DROP, PANIC,
                                   DROP, GUARD, RESUME, PANIC, PANIC, DROP, PANIC],
        GUARD: [DROP, DROP, RESUME, PANIC],
    }
    hints = {TREE:"ExtractIf", FLAT:"10retain_mut", REMOVE:"18remove_kv_tracking",
             LEAF:"14remove_leaf_kv", GUARD:"truncate..Dropper", DROP:"BTreeMap"}
    selected = {}
    for va, hint in hints.items():
        name, = [n for n in objects if hint in n]
        selected[va] = name

    def verify(va):
        name = selected[va]
        expected = slots[va]
        elf = ELFFile(BytesIO(objects[name]))
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name(name)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        body = sec.data()
        frame = index[va]
        check(sec.name == ".text."+name and sym["st_value"] == 0 and
              len(body) == sym["st_size"] == frame["end"] - va, "complete FDE and symbol")
        raw = read(va, len(body))
        table, = [s for s in elf.iter_sections()
                  if s["sh_type"] in ("SHT_RELA","SHT_REL") and s["sh_info"] == idx]
        masks, edges = [], []
        for r, target in zip(table.iter_relocations(), expected, strict=True):
            off, kind = r["r_offset"], r["r_info_type"]
            symbol = syms.get_symbol(r["r_info_sym"])
            label = symbol.name or elf.get_section(symbol["st_shndx"]).name
            addend = target - MAXIMUM - 4 if target in (MAXIMUM,MAXIMUM+4,MAXIMUM+8) else -4
            check(r["r_addend"] == addend and body[off:off+4] == bytes(4), "object field")
            dest = destination(raw, va, off, target)
            edge = dict(symbol=label, operand=va+off, destination=dest,
                        target_field=raw[off:off+4].hex())

            if target == SECONDS:
                literal = elf.get_section(symbol["st_shndx"]).data()
                check(kind == 2 and symbol["st_value"] == 0 and
                      literal == read(target,8) == struct.pack("<d",30.0), "seconds constant")
                edge["literal_hex"] = literal.hex()
            elif target in (MAXIMUM,MAXIMUM+4,MAXIMUM+8):
                check(kind == 2 and symbol["st_shndx"] == "SHN_UNDEF" and
                      constants[label] == read(MAXIMUM,12), "maximum timestamp")
                edge["literal_hex"] = constants[label].hex()
            elif target in got:
                check(kind == 9 and names[target] in label, "GOT symbol")
                edge["points_to"] = got[target]
            elif target in (MESSAGE, LOCATION):
                check(kind == 2 and symbol["st_value"] == 0, "panic data PC32")
                if target == MESSAGE:
                    message = elf.get_section(symbol["st_shndx"]).data()
                    check(message == read(target,32) == b"assertion failed: i < self.len()", "literal")
                    edge["message"] = message.decode()
                else:
                    edge.update(location(elf, symbol, target, read, dyn))
            else:
                check(kind == 4 and body[off-1] == 0xe8, "PLT32")
                if target == RESUME:
                    check(label == "_Unwind_Resume", "unwind call")
                else:
                    check(label.removeprefix(".text.") == selected[target], "callee symbol")
            masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
            edges.append(edge)
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], f"non-relocation difference at {va:#x}")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        record.update(unwind(elf, sym, frame, data))
        return record, body, raw

    def controls(record, body, raw, slots):
        va = record["start"]
        masks = record["relocations"]
        check(not compare(bytes([body[0]^1])+body[1:],raw,masks)["relocation_qualified"],
              "opcode control")
        try:
            compare(body[:-1],raw,masks)
        except ValueError:
            pass
        else:
            raise ValueError("truncated symbol accepted")
        for field, dest in zip(masks, slots, strict=True):
            pos = field["offset"]
            bad = bytearray(raw)
            bad[pos] ^= 1
            check(compare(body,bad,masks)["relocation_qualified"], "redirect control")
            try:
                destination(bad,va,pos,dest)
            except ValueError:
                continue
            raise ValueError("accepted redirected reference")
        copies = twins(text, base, body, masks, frames)
        check(any(c["start"] == va and c["slots"] == slots for c in copies), "self match")
        record.update(callers=incoming(text, base, va, frames), masked_fde_matches=copies)


    caller = index[0x2e098e0]
    context = []
    for site, target, prefix in [(0x2e0fddf,0x6172ba,"488d15"), (0x2e0c62a,0x6451c30,"488d0d")]:
        ins = read(site,7)
        check(caller["start"] <= site < caller["end"] and ins[:3] == bytes.fromhex(prefix)
              and rel32(ins,site,3) == target, "caller xref")
        context.append(dict(site=site, instruction=ins.hex(), destination=target))
    check(read(0x6172ba,27) == b"Pruned rpc request throttle", "diagnostic")
    check(struct.unpack("<QQII",read(0x6451c30,24)) == (0,29,909,13)
          and read(dyn[0x6451c30],29) == b"node/src/consensus/mempool.rs", "mempool location")

    blob, records, helpers = b"", [], []
    for va in slots:
        record, body, raw = verify(va)
        print(hex(va), record["raw_equal_bytes"], "/", record["bytes"], "raw equal,",
              len(record["relocations"]), "fields,", record["equal_non_relocation_bytes"], "outside fields", flush=True)
        if va not in REGISTER:
            helpers.append(record)
            continue
        controls(record, body, raw, slots[va])
        check([c["start"] for c in record["masked_fde_matches"]] == [va], "twin")
        site = 0x2e0fc16 if va == TREE else 0x2e0fa75
        check([(r["caller"],r["site"]) for r in record["callers"]] == [(caller["start"],site)], "caller")
        record["source_offset"] = len(blob)
        blob += body
        records.append(record)

    gaps = []
    for va in (DROP, LEAF):
        name = selected[va]
        elf = ELFFile(BytesIO(objects[name]))
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = elf.get_section(sym["st_shndx"])
        size = index[va]["end"] - va
        raw = read(va,size)
        gap = dict(name=name, start=va, source_length=sec.data_size, target_length=size,
                   source_sha256=sha(sec.data()), target_sha256=sha(raw))
        if va == DROP:
            fields = list(elf.get_section_by_name(".rela"+sec.name).iter_relocations())
            check(all(r["r_info_type"] in (2,9) for r in fields), "drop fields")
            masks = [dict(offset=r["r_offset"],width=4,kind=r["r_info_type"],addend=r["r_addend"]) for r in fields]
            gap.update(relocations=masks, **compare(sec.data(),raw,masks))
            check(len(gap["non_relocation_difference_offsets"]) == 14, "drop control")
        else:
            check(sec.data_size == 3337 and size == 954, "leaf control")
        print(hex(va), "open helper", sec.data_size, "vs", size, flush=True)
        gaps.append(gap)
    return blob, dict(records=records, helpers=helpers, open_helpers=gaps, caller=caller,
                      context=context, growth=grow)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="alloc " + ("BTreeMap ExtractIf::next" if r["start"] == TREE else
                                  "VecDeque::retain_mut") + ", RPC throttle, 30-second expiry with sent diagnostics",
                            component="consensus", dependency="rust-alloc", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/throttle-retain-deps")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    deps = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",deps],cwd=HARNESS,check=True)

    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        objects = build(tmp, deps/"release/deps")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        check(objects == build(tmp, deps/"release/deps"), "nondeterministic objects")
    blob, result = analyze(data, *objects)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        plain, _ = build(tmp, deps/"release/deps", True)
    name, = [n for n in plain if "10retain_mut" in n]
    elf = ELFFile(BytesIO(plain[name]))
    sec = elf.get_section_by_name(".text."+name)
    fields = list(elf.get_section_by_name(".rela"+sec.name).iter_relocations())
    check(all(r["r_info_type"] in (2,4,9) for r in fields), "control fields")
    masks = [dict(offset=r["r_offset"],width=4,kind=r["r_info_type"],addend=r["r_addend"]) for r in fields]
    off, = ELFFile(BytesIO(data)).address_offsets(FLAT)
    ctrl = compare(sec.data(), data[off:off+2108], masks)
    check(len(ctrl["non_relocation_difference_offsets"]) == 226, "plain deadline control")
    print("without inline hint, 226 deque differences outside fields", flush=True)
    files = [HERE/"probe.rs", HERE/"keys.rs", COMMON,
             HARNESS/"Cargo.lock", HARNESS/"Cargo.toml", HARNESS/"base/src/lib.rs",
             HARNESS/"support/src/lib.rs", HARNESS/"support/Cargo.toml", HARNESS/"base/Cargo.toml", GROWTH/"linked-comparison.json", GROWTH/"linked-code.bin"]
    doc = dict(target_sha256=DIGEST, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               **result, build=BUILD, keys=KEYS,
               plain=dict(**ctrl,relocations=masks,source_sha256=sha(sec.data())))
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds per probe", flush=True)
    print("opcode, truncation, plain deadline and all 43 root redirect controls passed", flush=True)
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/dep-rust-alloc-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
