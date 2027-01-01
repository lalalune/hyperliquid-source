"""RE-001 #3929. Static #115 comparison of three deque predicates."""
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

# The map drop is also a direct child here. Reuse its ELF checks.
COMMON = HERE.parent / "RE-001-node115-map-choice-drops/census.py"
shared = runpy.run_path(str(COMMON))
sha, check, rel32, destination, incoming, twins, frame_at = [
    shared[k] for k in ("sha", "check", "rel32", "destination", "incoming", "twins", "frame_at")]
DIGEST = shared["DIGEST"]
HARNESS = ROOT/"research/work-items/RE-001-i3917-bridge-retain-predicates/probe"
CARGO = "cargo +1.95.0 build --release -j4 --locked --offline -p support"
WINDOW_PREFIX = "node115-deque-expiry-"
EXPIRY, MEMBERSHIP = 0x24c3c50, 0x24c1880
TIMED, TIME_GUARD = 0x24c3050, 0x24b0b20
REGISTER = [MEMBERSHIP, TIMED, EXPIRY]
SECONDS, MAXIMUM = 0x459b70, 0x4679d0
DURATION, TIME_ADD, DAYS, STAMPS = 0x64e0f70, 0x64e0f78, 0x64e0aa0, 0x64e5128
GROUP, GUARD, BATCH, PAYLOAD = 0x24b45f0, 0x24aebc0, 0x24b5b90, 0x2309b80
ARC, CMP = 0x64e4cb8, 0x64dfb50
BASE = "rustc +1.95.0 --edition=2024 -O -Ccodegen-units=16 -Coverflow-checks=yes"
BUILD = BASE + " -Clto=thin -Clinker=true -Csave-temps"
KEYS = BASE + " --crate-type=rlib -Cembed-bitcode=yes"
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
GROW, COPY, MOVE, ASSERT = 0x64e5108, 0x64df508, 0x64df568, 0x64df730
MESSAGE, LOCATION = 0x457ee0, 0x64315c0
OUTER, ENTRY, SLICE = 0x24b4070, 0x24abea0, 0x24ac6f0
GROWTH = HERE.parent / "RE-002-node115-vecdeque-growth-link"


def build(tmp, deps, control=None):
    out = Path(tmp)
    chrono, = deps.glob("libchrono-*.rlib")
    support, = deps.glob("libsupport-*.rlib")
    flags = ["-L", f"dependency={deps}", "--extern", f"chrono={chrono}"]
    if control == "local_growth":
        extra = ["--cfg", "local_growth"]
    else:
        subprocess.run(KEYS.split() + flags + [HERE.relative_to(ROOT)/"keys.rs", "--out-dir", tmp],
                       cwd=ROOT, check=True)
        extra = ["--extern", f"keys={out/'libkeys.rlib'}"]
    if control in ("single", "copy_stamp"):
        extra.extend(["--cfg", control])
    subprocess.run(BUILD.split() + flags + ["--extern", f"support={support}", HERE.relative_to(ROOT)/"probe.rs",
                   "--out-dir", tmp] + extra, cwd=ROOT, check=True)
    # Multiple CGUs contain local copies. Select the one with retain_mut,
    # where the cleanup references are to local sections in that object.
    matches = []
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = path.read_bytes()
        elf = ELFFile(BytesIO(obj))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if "10retain_mut" in sym.name and sym["st_info"]["type"] == "STT_FUNC":
                matches.append((obj, sym.name, sym["st_size"]))
    check(len({r[2] for r in matches}) == len(matches), "duplicate retain size")
    constants = {}
    for path in out.glob("probe.support*.rcgu.o"):
        elf = ELFFile(BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_size"] == 12 and sym.name.startswith("anon.") and isinstance(sym["st_shndx"], int):
                section = elf.get_section(sym["st_shndx"])
                start = sym["st_value"]
                constants[sym.name] = section.data()[start:start+12]
    return {size: (obj, name, constants) for obj, name, size in matches}


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    reloc = elf.get_section_by_name(".rela.eh_frame")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = frame_at(data, frame["fde"])
    lsda = elf.get_section(refs[off+9])
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == {1343:80, 659:48, 151:32, 1548:68, 2572:68, 116:24, 210:36, 194:28}[sym["st_size"]],
          "LSDA reference")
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


def analyze(data, obj, name, constants, root, negative=False):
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

    got = {FREE: 0x635de30, PANIC: 0x1680cab, ASSERT: 0x1680e60, GROW: 0x5962b60, ARC: 0x5a8e7c0}
    imports = {COPY:"memcpy", MOVE:"memmove", CMP:"memcmp"}
    names = {FREE:"_rjem_sdallocx", PANIC:"panic_in_cleanup", ASSERT:"5panic", GROW:"grow_one", ARC:"drop_slow"}
    got.update({DURATION:0x15ed960, TIME_ADD:0x162a9a0, DAYS:0x16290d0, STAMPS:0x5962460})
    names.update({DURATION:"duration_from_seconds", TIME_ADD:"overflowing_add_signed",
                  DAYS:"add_days", STAMPS:"grow_one"})
    stamp = read(dyn[STAMPS], 100)
    check(index[dyn[STAMPS]]["end"] == dyn[STAMPS]+100
          and stamp[38:50] == bytes.fromhex("41b80400000041b92c000000")
          and rel32(stamp, dyn[STAMPS],54) == 0x5963650, "stamp growth")
    symbols = node.get_section_by_name(".dynsym")
    glob = {a: symbols.get_symbol(t >> 32).name for a,t,v in
            struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
            if t & 0xffffffff == 6 and v == 0}
    check(all(glob[a] == label for a,label in imports.items()), "memory imports")
    # Cross-check the existing independently linked grow_one, including
    # alignment 1 and width 32 at the call to finish_grow.
    prior = json.loads((GROWTH/"linked-comparison.json").read_bytes())
    check(prior["target_sha256"] == DIGEST, "growth digest")
    grow, = [r for r in prior["records"] if r["id"] == "node115-coll-w12-5962b60"]
    start, size = grow["offset"], grow["length"]
    candidate = (GROWTH/"linked-code.bin").read_bytes()[start:start+size]
    check(sha(candidate) == grow["sha256"] and candidate == read(dyn[GROW], size)
          and size == index[dyn[GROW]]["end"] - dyn[GROW] == 100
          and candidate[38:50] == bytes.fromhex("41b80100000041b920000000")
          and rel32(candidate, dyn[GROW], 54) == grow["binding"] == 0x5963650, "growth specialization")
    check(all(dyn[a] == dst for a, dst in got.items()), "GOT bindings")
    stub = read(RESUME, 6)
    slot = rel32(stub, RESUME, 2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")


    helpers = {}
    slots = [GROW, GROW, COPY, MOVE, COPY, FREE, OUTER, FREE, OUTER, OUTER,
             MESSAGE, LOCATION, ASSERT, ENTRY, PANIC, ENTRY, SLICE, RESUME,
             PANIC, PANIC, ENTRY, PANIC]
    children = {SLICE: ("Payload", [FREE, OUTER, ENTRY, RESUME, PANIC]),
                ENTRY: ("Payload", [FREE, OUTER]),
                OUTER: ("probe..Outer", [FREE, 0x2448aa0, 0x247e180, FREE, FREE,
                        0x2448aa0, 0x2448aa0, 0x24adbf0, 0x24b5cc0, RESUME, PANIC, PANIC])}
    deeper = {0x2448aa0:"dying_next", 0x247e180:"BTreeMap", 0x24adbf0:"L1Map", 0x24b5cc0:"Option"}
    if root in (MEMBERSHIP,TIMED):
        slots = [CMP, CMP, GROUP, GROUP, GROUP, MESSAGE, LOCATION, ASSERT, GROUP,
                 PANIC, GROUP, GUARD, RESUME, PANIC, PANIC, GROUP, PANIC]
        children = {GUARD: ("Dropper", [GROUP, GROUP, RESUME, PANIC]),
                    GROUP: ("Group", [ARC, PAYLOAD, FREE, BATCH, PANIC, PAYLOAD, FREE, RESUME, PANIC]),
                    BATCH: ("Batch", [PAYLOAD, FREE, PAYLOAD, FREE, RESUME, PANIC])}
        deeper = {PAYLOAD:"Payload"}
        if root == TIMED:
            predicate = [SECONDS,DURATION,TIME_ADD,DAYS,MAXIMUM+4,MAXIMUM+8,MAXIMUM,CMP,STAMPS]
            slots = predicate * 2 + [TIME_GUARD if a == GUARD else a for a in slots[2:]]
            children[TIME_GUARD] = children.pop(GUARD)

    def verify(name, va, expected):
        elf = ELFFile(BytesIO(obj))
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
                      literal == read(target,8) == struct.pack("<d",20.0), "seconds constant")
                edge["literal_hex"] = literal.hex()
            elif target in (MAXIMUM,MAXIMUM+4,MAXIMUM+8):
                check(kind == 2 and symbol["st_shndx"] == "SHN_UNDEF" and
                      constants[label] == read(MAXIMUM,12), "maximum timestamp")
                edge["literal_hex"] = constants[label].hex()
            elif target in got:
                check(kind == 9 and names[target] in label, "GOT symbol")
                edge["points_to"] = got[target]
            elif target in imports:
                check(kind == 9 and label == imports[target], "memory operation")
            elif target in (MESSAGE, LOCATION):
                check(kind == 2 and symbol["st_value"] == 0, "panic data PC32")
                if target == MESSAGE:
                    message = elf.get_section(symbol["st_shndx"]).data()
                    check(message == read(target,32) == b"assertion failed: i < self.len()", "literal")
                    edge["message"] = message.decode()
                else:
                    edge.update(location(elf, symbol, target, read, dyn))
            elif target in deeper:
                check(kind == 4 and va in (OUTER,GROUP,BATCH) and deeper[target] in label, "nested helper")
            else:
                check(kind == 4 and body[off-1] in (0xe8, 0xe9), "PLT32")
                if target == RESUME:
                    check(label == "_Unwind_Resume", "unwind call")
                else:
                    child = label.removeprefix(".text.")
                    hint, child_edges = children[target]
                    check(hint in child, "child selection")
                    if target not in helpers:
                        helpers[target] = verify(child, target, child_edges)[0]
                    check(helpers[target]["name"] == child, "inconsistent child binding")
            masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
            edges.append(edge)
        metrics = compare(body, raw, masks)
        if negative and va == root:
            check(not metrics["relocation_qualified"] and len(metrics["non_relocation_difference_offsets"]) == 40,
                  "stamp copy control")
            return dict(start=va, source_body_sha256=sha(body), **metrics), body, raw
        check(metrics["relocation_qualified"], f"non-relocation difference at {va:#x}")
        record = dict(**frame, name=name, source_body_sha256=sha(body), target_body_sha256=sha(raw),
                      relocations=masks, edges=edges, **metrics)
        if va != ENTRY:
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


    check("vec_deque" in name and "10retain_mut" in name, "root symbol")
    record, body, raw = verify(name, root, slots)
    if negative:
        return record
    controls(record, body, raw, slots)
    check(len(helpers) == 3, "cleanup graph")
    check([c["start"] for c in record["masked_fde_matches"]] == [root], "twin")
    if root == MEMBERSHIP:
        check([(r["caller"],r["site"]) for r in record["callers"]] ==
              [(0x2e210f0,0x2e2129f)], "membership call")
        record.update(caller_frame=index[0x2e210f0])
        return body, record, list(helpers.values())
    check([(r["caller"],r["site"]) for r in record["callers"]] ==
          [(0x2e157c0,0x2e18453 if root == TIMED else 0x2e18be4)], "incoming call")
    caller = index[0x2e157c0]
    context = []
    for site, loc, line, col in [(0x2e179b0,0x6451bb8,516,38),(0x2e179f9,0x6451bd0,517,47)]:
        instruction = read(site,7)
        check(caller["start"] <= site < caller["end"] and instruction[:3] in
              (bytes.fromhex("488d15"), bytes.fromhex("488d0d")) and
              rel32(instruction,site,3) == loc, "caller location xref")
        meta = read(loc,24)
        check(struct.unpack("<QQII",meta) == (0,29,line,col) and
              read(dyn[loc],29) == b"node/src/consensus/mempool.rs", "mempool path")
        context.append(dict(site=site, instruction=instruction.hex(), location=loc,
                            fields=meta.hex(), path_va=dyn[loc], line=line, column=col))
    record.update(caller_frame=caller, caller_locations=context)
    if root == EXPIRY:
        record.update(growth_binding=grow)
    else:
        record.update(stamp_growth_sha256=sha(stamp))
    return body, record, list(helpers.values())


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        check(all(w["start"] != r["start"] for w in windows), "duplicate window")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="alloc VecDeque::retain_mut, " + (
                                "408-byte rows with saturating expiry and 32-byte key collection"
                                if r["start"] == EXPIRY else
                                "120-byte rows with 20-second grace and set membership"
                                if r["start"] == TIMED else "104-byte rows retained by 32-byte BTreeSet membership"),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/deque-expiry-deps")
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
    check(sorted(objects) == [1343,1548,2572], "positive extents")
    controls = {}
    for cfg in ["single","local_growth","copy_stamp"]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            alternate = build(tmp, deps/"release/deps", cfg)
            controls[cfg] = sorted(alternate)
            if cfg == "copy_stamp":
                copy_result = analyze(data,*alternate[2572],TIMED,negative=True)
                print("tuple copy, non-relocation differences",len(copy_result["non_relocation_difference_offsets"]))
        print(cfg, controls[cfg])
    check(controls == {"single":[1343,1516], "local_growth":[1327,1548,2556],"copy_stamp":[1343,1548,2572]}, "negative extents")
    blob, records, helpers = b"", [], []
    for va, size in [(MEMBERSHIP,1548),(TIMED,2572),(EXPIRY,1343)]:
        body, record, children = analyze(data, *objects[size], va)
        record["source_offset"] = len(blob)
        blob += body
        records.append(record)
        helpers.extend(children)
        for r in [record]+children:
            print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
                  len(r["relocations"]), "fields,", r["equal_non_relocation_bytes"], "equal outside fields")
    files = [HERE/"probe.rs", HERE/"keys.rs", HERE/"set.rs", COMMON, ROOT/"src/node115-base/src/l1_map.rs",
             HARNESS/"Cargo.lock", HARNESS/"Cargo.toml", HARNESS/"base/src/lib.rs",
             HARNESS/"support/src/lib.rs", HARNESS/"support/Cargo.toml", HARNESS/"base/Cargo.toml", GROWTH/"linked-comparison.json", GROWTH/"linked-code.bin"]
    doc = dict(target_sha256=DIGEST, cargo=CARGO, compiler=version, builds=2,
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},
               records=records, helpers=helpers, build=BUILD, keys=KEYS, control_sizes=controls, copy_control=copy_result)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds per probe")
    print("opcode, truncation, single key, local growth and all 72 root redirect controls passed")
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
