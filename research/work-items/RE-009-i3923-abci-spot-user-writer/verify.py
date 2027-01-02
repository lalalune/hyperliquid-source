"""RE-009 #3923. Build or replay the Linux #115 owned-buffer SpotUserState writer."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT)
CODE = Path("research/byte-windows/fp-abci-3923-spot-user-writer.json")
DATA = Path("research/data-windows/fp-abci-3923-spot-user-unwind.json")
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3BFF1D0, 0x3BFF708
SIZE = END - START
FDE, CIE, LSDA, HEADER = 0x12429BC, 0x103D604, 0x2F7468, 0xC20904
CLEANUP, RESUME = 0x64DF4C0, 0x63F0A50
# Expected roles, in instruction order. Repeated symbols must agree in both directions.
EQ_B, EQ_D, MAP, ARRAY = 0x3D23830, 0x3D22800, 0x3D4F9A0, 0x3D50540
ROWS_B, ROWS_D, VOLUME = 0x4194940, 0x414DF50, 0x3675580
GROW, DROP_D, DROP_B = 0x43BD910, 0x45345B0, 0x452CAF0
DESTS = (EQ_B, EQ_D, MAP, ARRAY, EQ_B, ROWS_B, EQ_D, ROWS_D, VOLUME) + (GROW,) * 6 + (
    DROP_D, CLEANUP, DROP_B, CLEANUP, DROP_D, CLEANUP, DROP_B, RESUME, CLEANUP)
ROLES = {
    EQ_B: "PartialEq$GT$2eq", EQ_D: "PartialEq$GT$2eq",
    MAP: "write_map_len", ARRAY: "write_array_len", ROWS_B: "collect_seq", ROWS_D: "collect_seq",
    VOLUME: "..Volume$GT$9serialize", GROW: "do_reserve_and_handle",
    DROP_D: "drop_in_place$LT$spot_user_writer..History", DROP_B: "..Map$LT$u64$C$spot_user_writer..Balance",
    CLEANUP: "panic_in_cleanup", RESUME: "_Unwind_Resume",
}
# Additional direct edges from the containing state and the two pair writers.
ROUTES = {
    0x3C13960: {0x3C13FB2: 0x41C6110, 0x3C13FD2: 0x417A2C0},
    0x417A2C0: {0x417A6F4: START},
    ROWS_B: {0x4194A9B: 0x41BFB40, 0x4194B35: 0x41BFB40},
    0x41BFB40: {0x41BFBB8: 0x41CFC10, 0x41BFC78: 0x3BFFF90},
    0x41CFC10: {0x41CFCE8: 0x3D51450},
    ROWS_D: {0x414E0CB: 0x41C29E0, 0x414E165: 0x41C29E0},
    0x41C29E0: {0x41C2A58: 0x41CFFB0, 0x41C2B18: 0x3674BC0},
    0x41CFFB0: {0x41D0096: 0x41B0BE0},
    0x41B0BE0: {0x41B0C55: 0x41C6610},
    0x3BFFF90: {0x3C00059: 0x3D51450, 0x3C000B7: 0x3D51450, 0x3C00111: 0x3D51450},
    0x3674BC0: {0x3674C75: 0x3D51450, 0x3674CCC: 0x3D51450},
    VOLUME: {0x3675635: 0x3D51450, 0x367568C: 0x3D51450},
}
# Literal stores, field offsets, row indexing and error paths. ELF VAs throughout.
OBS = {
    0x3C13FC1: "498d97f0030000",                  # user_states field at +0x3f0
    0x3BFF210: "4d8d6720",                       # D at +0x20
    0x3BFF24A: "498b4f4831ed490b4f40",           # test both S words
    0x3BFF25C: "41807e1b00",                     # mode at +0x1b
    0x3BFF28E: "4889134889430848894b10",         # three words on length error
    0x3BFF392: "48c1e2054801f2",                 # b rows of 32
    0x3BFF464: "498b0424",                       # D through the existing +0x20 pointer
    0x3BFF4D0: "488d0c49488d3cca",               # D rows of 24
    0x3BFF53D: "4983c740",                       # S at +0x40
    0x3BFF592: "4c892b",                         # success tag
    0x3BFF597: "488b442460488943100f10442450",   # collect_seq error
    0x3BFF5A7: "488b442418488943100f10442408",   # S error
    EQ_B: "488b4f18483b4e187541", EQ_D: "488b4718483b46187541",
    0x452CB46: "48c1e605", 0x4534606: "48c1e003488d3440",  # drop sizes 32 and 24
    0x41CFCDF: "488b12",                         # unsigned token word
    0x41BFB7C: "c6043092", 0x41C2A1C: "c6043092",  # pair markers
}
KEYS = {
    "bDS": (0x3BFF31E, 0x3BFF459, 0x3BFF570), "the": (0x3C00043, 0x3C000A1, 0x3C000FB),
    "ac": (0x3674C61, 0x3674CB8), "sr": (0x3675621, 0x3675678),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(data):
    return (json.dumps(data, indent=1, sort_keys=True) + "\n").encode()


def read(node, section, addr, length):
    sec = node.secs[section]
    off = addr - sec["address"]
    require(0 <= off and off + length <= sec["size"], "section bounds")
    off += sec["offset"]
    return node.data[off:off + length]


def dest(pc, ins, opcode=b"\xe8"):
    require(len(ins) == len(opcode) + 4 and ins.startswith(opcode), f"opcode at {pc:#x}")
    return pc + len(ins) + int.from_bytes(ins[-4:], "little", signed=True)


def routes(node):
    links, anchors = [], {}
    for parent, sites in ROUTES.items():
        end = node.fdes[parent]["end"]
        for site, address in sites.items():
            ins = node.body(site, 5)
            require(parent <= site and site + 5 <= end and address in node.fdes and
                    dest(site, ins) == address, f"call from {site:#x}")
            links.append(dict(parent=parent, end=end, site=site, target=address, hex=ins.hex()))
    for pc, run in OBS.items():
        require(node.body(pc, len(run)//2).hex() == run, f"observation at {pc:#x}")
        anchors[hex(pc)] = run
    for text, pcs in KEYS.items():
        for key, pc in zip(text.encode(), pcs, strict=True):
            for loc, byte in [(pc-20, 0xA1), (pc, key)]:
                ins = node.body(loc, 4)
                require(ins == bytes([0xC6, 4, 0x31, byte]), f"key store at {loc:#x}")
                anchors[hex(loc)] = ins.hex()
    label = node.body(0x3C13FA1, 12)
    address = dest(0x3C13FA1, label[:7], b"\x48\x8d\x35")
    require(label[7:] == b"\xba\x0b\0\0\0" and address == 0x7B9CAF and
            read(node, ".rodata", address, 11) == b"user_states", "state name")
    anchors["0x3c13fa1"] = label.hex()
    fmt = node.body(0x41B0C36, 6)
    require(dest(0x41B0C36, fmt, b"\xff\x15") == 0x64E1158, "date formatter")
    anchors["0x41b0c36"] = fmt.hex()
    return dict(label="user_states", label_va=address, instructions=anchors, edges=links)


def dynamic(node):
    """Check the GOT, personality and date formatter against dynamic RELATIVE entries."""
    expected = {CLEANUP: 0x1680CAB, 0x64E1158: 0x1628BC0, 0x64EFA28: 0x5CAD7B0}
    slots = {}
    for section in [".rela.dyn", ".rela.plt"]:
        s = node.secs[section]
        raw = read(node, section, s["address"], s["size"])
        for place, info, value in struct.iter_unpack("<QQq", raw):
            if place in expected:
                require(section == ".rela.dyn" and info == 8 and place not in slots and
                        value == expected[place] and value in node.fdes, "RELATIVE destination")
                slots[place] = value
            if place == 0x64EE178:
                names = list(node._symtab(".dynsym", ".dynstr"))
                require(section == ".rela.plt" and info & 0xffffffff == 7 and value == 0 and
                        names[info >> 32][0] == "_Unwind_Resume" and place not in slots, "unwind import")
                slots[place] = "_Unwind_Resume"
    require(slots == {**expected, 0x64EE178: "_Unwind_Resume"}, "missing dynamic edge")
    jump = read(node, ".plt", RESUME, 6)
    require(dest(RESUME, jump, b"\xff\x25") == 0x64EE178, "unwind PLT jump")
    require(node.cies[CIE]["personality_slot"] == 0x64EFA28, "CIE personality")
    return dict(plt=jump.hex(), slots={hex(k): v for k, v in slots.items()})


def verify_links(node, target, body, rows):
    require(len(target) == len(body) == SIZE and len(rows) == len(DESTS), "writer extent or call count")
    by_target, by_symbol, links = {}, {}, []
    for row, address in zip(rows, DESTS, strict=True):
        off, name = row["offset"], row["symbol"]
        opcode = b"\xff\x15" if address == CLEANUP else b"\xe8"
        require((row["kind"], row["width"], row["addend"]) == (9 if address == CLEANUP else 4, 4, -4)
                and body[off:off+4] == bytes(4) and body[off-len(opcode):off] == opcode,
                "compiler call field")
        require(ROLES[address] in name and by_target.setdefault(address, name) == name and
                by_symbol.setdefault(name, address) == address, "call symbol")
        site = START + off - len(opcode)
        ins = target[site-START:off+4]
        require(dest(site, ins, opcode) == address, f"call target at {site:#x}")
        require(address in (CLEANUP, RESUME) or address in node.fdes, "call without FDE")
        links.append(dict(site=site, destination=address, hex=ins.hex()))
    return links


def check_disassembly(node, links):
    """Optional at replay, required for both clean builds."""
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = {}
    for start in {START, *ROUTES}:
        size = node.fdes[start]["end"] - start
        ins = list(decoder.disasm_lite(node.body(start, size), start))
        require(sum(i[1] for i in ins) == size, "incomplete instruction decode")
        calls[start] = {pc for pc, _, op, _ in ins if op == "call"}
    require(calls[START] == {edge["site"] for edge in links}, "incomplete writer call bindings")
    for parent, sites in ROUTES.items():
        require(sites.keys() <= calls[parent], "parent call boundary")
    print("Capstone", capstone.__version__, "full decode of", len(calls), "FDEs,", len(links), "writer calls")


def unpack_frame(f):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in f.items()
            if k in (*uw.FIELDS, "sites", "filters")}


def unwind(node, source, links):
    want = node.frame(START)
    require((want["fde"], want["cie_va"], want["lsda_va"]) == (FDE, CIE, LSDA), "unwind addresses")
    require(encode(source) == encode(unpack_frame(want)), "unwind metadata")
    require(want["range"] == SIZE and want["personality"] == "rust_eh_personality" and
            not want["types"] and want["filters"] == {1: (-1,)}, "unwind identity")
    # A panic in either comparison drops the default value of the right type.
    # Each destructor in turn has a panic-in-cleanup landing pad.
    pads = []
    for index, drop, panic in [(0, 21, 23), (1, 19, 20), (4, 17, 18), (6, 15, 16)]:
        for src, dst, delta, action in [(index, drop, 8, 0), (drop, panic, 0, 1)]:
            pc = links[src]["site"] - START
            matches = [(landing, act) for begin, size, landing, act in want["sites"] if begin <= pc < begin+size]
            landing = links[dst]["site"] - START - delta
            require(matches == [(landing, action)], "landing pad")
            pads.append(dict(site=START+pc, landing=START+landing, callee=links[dst]["destination"], action=action))
    # Reconstruct link-time offsets from the chosen placement. FDE tail includes
    # the augmentation length, LSDA pointer field and all CFA instructions.
    cfa = bytes.fromhex(source["cfa"])
    require(cfa[:5] == b"\x04\0\0\0\0", "LSDA augmentation")
    fde = (struct.pack("<IIiI", 12+len(cfa), FDE+4-CIE, START-(FDE+8), source["range"])
           + cfa[:1] + struct.pack("<i", LSDA-(FDE+17)) + cfa[5:])
    base = node.secs[".eh_frame_hdr"]["address"]
    prefix = read(node, ".eh_frame_hdr", base, 12)
    rank = sorted(node.fdes).index(START)
    require(prefix[:4] == b"\x01\x1b\x03\x3b" and base+12+8*rank == HEADER and
            int.from_bytes(prefix[8:], "little") == len(node.fdes), "binary search table position")
    header = struct.pack("<ii", START-base, FDE-base)
    parts = [(".eh_frame", FDE, fde), (".gcc_except_table", LSDA, bytes.fromhex(source["lsda"])),
             (".eh_frame_hdr", HEADER, header)]
    for section, at, rebuilt in parts:
        require(rebuilt == read(node, section, at, len(rebuilt)), f"record at {at:#x}")
    return parts, pads


def objects(path):
    funcs = {}
    for f in sorted(path.glob("*.rcgu.o")):
        obj = uw.Object(f.read_bytes())
        for names, section, at, length in obj.functions():
            for name in names:
                require(name not in funcs, "duplicate object symbol")
                funcs[name] = obj, section, at, length
    return funcs


def extract(function):
    obj, section, at, length = function
    body = obj.section(section)[at:at+length]
    rows = [dict(offset=q-at, width=4, kind=k, addend=a, symbol=obj.symbol(idx))
            for q, (k, idx, a) in sorted(obj.relocations(section).items()) if at <= q < at+length]
    require(len(body) == length and all(r["kind"] in (2, 4, 9) for r in rows), "object excerpt")
    return body, rows


def build_output(directory):
    old, new = objects(directory/"baseline"), objects(directory/"probe")
    (symbol,) = (s for s in new if "SpotUserState$GT$9serialize" in s)
    before, baseline = extract(old[symbol])
    body, rows = extract(new[symbol])
    require(baseline == rows, "baseline uses a different call layout")
    obj, section, at, _ = new[symbol]
    frame = obj.frame(section, at)
    prior, sec, pos, _ = old[symbol]
    require(prior.frame(sec, pos) == frame, "baseline frame")
    children, offsets = bytearray(), []
    for address, symbol_name in dict(zip(DESTS, (r["symbol"] for r in rows), strict=True)).items():
        if address in (CLEANUP, RESUME):
            continue
        child, rel = extract(new[symbol_name])
        offsets.append(dict(destination=address, symbol=symbol_name, offset=len(children), length=len(child),
                            relocations=rel))
        children.extend(child)
    return (body, before, bytes(children), dict(symbol=symbol, relocations=rows, frame=unpack_frame(frame),
                                               helpers=offsets))


def stored():
    record = bp.loads_evidence((HERE/"records.json").read_bytes())
    compiler = {k: record[k] for k in ("symbol", "relocations", "frame", "helpers")}
    return ((HERE/"writer.bin").read_bytes(), (HERE/"baseline.bin").read_bytes(),
            (HERE/"helpers.bin").read_bytes(), compiler)


def audit_helpers(node, raw, compiler):
    """Only the parent is proposed for registration. Retain unsuccessful helper comparisons."""
    symbols = dict(zip(DESTS, (r["symbol"] for r in compiler["relocations"]), strict=True))
    expected = [d for d in symbols if d not in (CLEANUP, RESUME)]
    require([r["destination"] for r in compiler["helpers"]] == expected, "helper list")
    stats = []
    offset = 0
    for meta in compiler["helpers"]:
        va = meta["destination"]
        require(meta["symbol"] == symbols[va] and meta["offset"] == offset, "helper binding")
        end = node.fdes[va]["end"]
        target = node.body(va, end-va)
        source = raw[offset:offset+meta["length"]]
        require(len(source) == meta["length"] > 0, "helper extent")
        comparison = bp.compare(source, target, meta["relocations"]) if len(source) == len(target) else None
        stats.append(dict(start=va, end=end, source_length=len(source), source_sha256=sha(source),
                          target_sha256=sha(target), comparison=comparison))
        offset += len(source)
    require(offset == len(raw), "helper blob")
    return stats


def artifacts(node, source, decode=False):
    body, before, helpers, compiler = source
    require(node.fdes[START]["end"] == END and "SpotUserState$GT$9serialize" in compiler["symbol"], "bounds")
    target = node.body(START, SIZE)
    rows = compiler["relocations"]
    links = verify_links(node, target, body, rows)
    if decode:
        check_disassembly(node, links)
    parts, pads = unwind(node, compiler["frame"], links)
    comparison = bp.compare(body, target, rows)
    baseline = bp.compare(before, target, rows)
    require(comparison["relocation_qualified"] and comparison["relocation_bytes"] == 96,
            "writer differs beyond compiler call operands")
    require(baseline["non_relocation_difference_offsets"] == [0x296, 0x297] and
            before[0x294:0x298] == bytes.fromhex("498b4720"), "baseline register selection")
    details = dict(**compiler, source_sha256=sha(body), target_sha256=SHA,
                   start=START, end=END, target_body_sha256=sha(target), target_hex=target.hex(),
                   comparison=comparison, baseline_comparison=baseline, baseline_sha256=sha(before),
                   bindings=links, landing_pads=pads, routes=routes(node), dynamic=dynamic(node),
                   helper_comparisons=audit_helpers(node, helpers, compiler))
    evidence = str(PACKET/"records.json")
    window = dict(id="node115-abci-spot-user-writer-3bff1d0", target="node115", component="abci",
                  start=START, end=END, label="Spot user_states value b/D/S, owned MessagePack buffer",
                  boundary_basis="Whole .text FDE, Rust STT_FUNC, incoming call, exception table and CFA",
                  source_kind="Independent Rust 1.95.0 ThinLTO Serialize with checked arithmetic",
                  target_body_sha256=sha(target), evidence=evidence,
                  source=dict(path=str(PACKET/"writer.bin"), offset=0, encoding="binary",
                              length=len(body), body_sha256=sha(body)),
                  relocations=dict(path=evidence, pointer=["relocations"]))
    old = json.loads((HERE / "previous.json").read_bytes())
    require(old["id"] == "node115-vendored-p16-spot-user-state-vec-3bff1d0" and
            all(old[k] == window[k] for k in ("start", "end", "target", "component", "target_body_sha256")),
            "previous writer")
    prior = (ROOT / old["source"]["path"]).read_bytes()
    report = json.loads((ROOT / old["relocations"]["path"]).read_bytes())
    record = report["records"][0]
    require(report["target_sha256"] == SHA and (record["start"], record["end"]) == (START, END)
            and record["source_body_sha256"] == sha(prior) == old["source"]["body_sha256"]
            and old["relocations"]["pointer"] == ["records", 0, "relocations"]
            and record["target_body_sha256"] == sha(target), "previous source")
    old_result = bp.compare(prior, target, record["relocations"])
    require(old_result["non_relocation_difference_offsets"] == [0x123, 0x124]
            and not old_result["relocation_qualified"], "previous negative")
    window.update(id=old["id"], prior_candidate=old)
    data, blob = [], b""
    for name, at, raw in parts:
        data.append(dict(id=f"node115-abci-spot-user-writer-unwind-{at:x}", target="node115", component="abci",
                         label=f"Spot user_states writer {name} record for 0x3bff1d0",
                         section=name, address=at, size=len(raw), evidence=evidence,
                         boundary_basis="Single compiler writer FDE, parsed LSDA or corresponding search table row",
                         source_kind="Rust 1.95.0 object unwind records with computed link offsets at target placement",
                         target_body_sha256=sha(read(node, name, at, len(raw))), relocations=None,
                         source=dict(path=str(PACKET/"unwind.bin"), offset=len(blob), length=len(raw),
                                     encoding="binary", body_sha256=sha(raw))))
        blob += raw
    details["unwind"] = [dict(section=d["section"], address=d["address"], size=d["size"],
                              sha256=d["source"]["body_sha256"]) for d in data]
    return {PACKET/"records.json": encode(details), PACKET/"writer.bin": body, PACKET/"baseline.bin": before,
            PACKET/"helpers.bin": helpers, PACKET/"unwind.bin": blob,
            CODE: encode(dict(schema_version=1, windows=[window])),
            DATA: encode(dict(schema_version=1, windows=[], data_windows=data))}


def controls(node, source):
    body, _, _, compiler = source
    rows = compiler["relocations"]
    target = node.body(START, SIZE)
    mask = {q for row in rows for q in range(row["offset"], row["offset"]+row["width"])}
    for i in range(SIZE):
        bad = bytearray(target)
        bad[i] ^= 1
        comparison = bp.compare(body, bad, rows)
        if i not in mask:
            require(comparison["non_relocation_difference_offsets"] == [i], f"fixed mutation {i}")
        else:
            require(comparison["relocation_qualified"], "redirect is in a call field")
            try:
                verify_links(node, bad, body, rows)
            except ValueError as exc:
                require(str(exc).startswith("call target"), "unexpected redirect failure")
            else:
                raise ValueError(f"accepted redirection at {i}")
    # Exercise the same record comparator used for compiler frames, including the exception table.
    links = verify_links(node, target, body, rows)
    frame = compiler["frame"]
    count = 0
    for field in ("lsda", "cie", "cfa"):
        buf = bytes.fromhex(frame[field])
        for pos in range(len(buf)):
            bad = bytearray(buf)
            bad[pos] ^= 1
            try:
                unwind(node, {**frame, field: bad.hex()}, links)
            except ValueError as exc:
                require(str(exc) == "unwind metadata", "unexpected corruption failure")
                count += 1
            else:
                raise ValueError(f"accepted {field} mutation at {pos}")
    return len(body)-len(mask), len(mask), count


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--builds", nargs=2, type=Path, metavar=("LEFT", "RIGHT"))
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.builds, "writing requires two builds")
    require(uw.SHA256 == SHA, "target selection")
    node = uw.load_target()
    print("RE-009 #3923 Linux x86-64 node #115", SHA)
    if args.builds:
        left, right = args.builds
        require(left.resolve() != right.resolve(), "two different build directories required")
        source = build_output(left)
        require(source == build_output(right), "builds differ")
        print("two builds agree including helpers, symbols, call fields, baseline and unwind")
    else:
        source = stored()
    outputs = artifacts(node, source, decode=bool(args.builds))
    for path, value in outputs.items():
        if args.write:
            require(not (ROOT/path).is_symlink(), "refuse symlink output")
            (ROOT/path).write_bytes(value)
        require((ROOT/path).read_bytes() == value, f"replay mismatch in {path}")
    doc = bp.loads_evidence(outputs[PACKET/"records.json"])
    print(f"writer {START:#x}..{END:#x} ({SIZE} bytes)", sha(source[0]))
    print("baseline non-relocation differences", [hex(i) for i in doc["baseline_comparison"]["non_relocation_difference_offsets"]])
    c = doc["comparison"]
    print(c["raw_equal_bytes"], "raw,", c["equal_non_relocation_bytes"], "equal outside",
          c["relocation_bytes"], "bytes in", len(doc["bindings"]), "checked call fields")
    print("unwind", [(row["section"], row["size"]) for row in doc["unwind"]],
          "landing pads", len(doc["landing_pads"]))
    for r in doc["helper_comparisons"]:
        diff = "extent" if r["comparison"] is None else len(r["comparison"]["non_relocation_difference_offsets"])
        print(f"helper {r['start']:#x} source {r['source_length']} target {r['end']-r['start']} differences {diff}")
    print("rejected one-bit mutations (fixed bytes, redirected operands, unwind)", controls(node, source))


if __name__ == "__main__":
    main()
