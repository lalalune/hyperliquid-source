"""RE-007 #3916. Rebuild margin risk unwind records, never execute the capture."""
import hashlib
import json
import os
from pathlib import Path
from struct import pack_into, unpack_from
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
from unwind_registry import frame_digest

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK = Path("work/i3916-pair-b")
PROBE = "research/work-items/RE-007-node115-margin-comparison/probe.rs"
BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "codegen-units=16", "--emit=obj", PROBE]
STARTS = (0x38b5300, 0x38b54b0, 0x37c0bf0, 0x37c0de0, 0x37c1b60, 0x37c0890)
LOCATIONS = (0x646ec08, 0x646ec20, 0x646e368)
PERSONALITY, UNWRAP = 0x64efa28, 0x64df830
check = uc.require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=WORK) as out:
        subprocess.run(BUILD + ["--out-dir", out], check=True)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.o"))}


def disp(data, pos):
    return unpack_from("<i", data, pos)[0]


def caller(image, row):
    pc, va = row["caller"], row["start"]
    slot = row.get("caller_slot")
    parent = 0x448b800 if slot else 0x38b5600
    ins = image.body(pc, 6 if slot else 5)
    check(parent <= pc and pc + len(ins) <= image.fdes[parent]["end"], "caller FDE")
    check(ins[:-4] == (b"\xff\x15" if slot else b"\xe8") and
          pc + len(ins) + disp(ins, len(ins)-4) == (slot or va), "caller operand")
    if slot:
        check(image.slots[slot] == hex(va), "caller slot")
    return dict(parent=hex(parent), pc=hex(pc), raw=ins.hex(), slot=hex(slot) if slot else None)


def sites(data, body, va):
    table = uc.parse_lsda(data, 0, len(data), None)
    check(table["raw"] == data and not table["types"] and not table["filters"], "LSDA extent")
    first, middle, last = table["sites"]
    off, size, pad, action = middle
    check(first == (0, off, 0, 0) and size == 13 and not action and
          last == (off + size, len(body) - off - size, 0, 0), "protected span")
    check(pad == len(body)-2 and body[pad:] == b"\x0f\x0b", "landing pad")
    ins = body[off:off+13]
    check(ins[:3] == b"\x48\x8d\x3d" and va + off + 7 + disp(ins, 3) == LOCATIONS[1],
          "protected Location")
    check(ins[7:9] == b"\xff\x15" and va + off + 13 + disp(ins, 9) == UNWRAP, "protected call")
    return dict(rows=table["sites"], protected=hex(va+off), call=hex(va+off+7),
                raw=ins.hex(), landing=hex(va+pad), landing_raw=body[pad:].hex())


def reject(label, fn, reason):
    try:
        fn()
    except ValueError as error:
        if str(error) == reason:
            return label
        raise
    raise ValueError("accepted " + label)


def navigation(image, objects, name, va):
    # The LEA imports this Location from another codegen unit. Its pointer is a RELA.
    (file, obj, index), = [(file, obj, sh) for file, obj in objects.items()
                           for n, kind, sh, at, size in obj.syms
                           if kind == 1 and size == 24 and not at and obj.text(n) == name]
    loc = obj.section(index)
    kind, sym, add = obj.relocations(index)[0]
    _, _, section, offset, _ = obj.syms[sym]
    pos = image._offset(".data.rel.ro", va)
    length = unpack_from("<Q", loc, 8)[0]
    string = obj.section(section)[offset:offset+length]
    ref = image._offset(".rodata", int(image.slots[va], 16))
    check((kind, add) == (1, 0) and loc == image.data[pos:pos+24] and
          string == image.data[ref:ref+length], "compiled navigation Location")
    return dict(symbol=name, object=file, section=index, payload=loc.hex(), path=string.decode())


def compare_one(image, objects, w):
    va, src = w["start"], w["source"]
    prior = json.loads(Path(w["evidence"]).read_text())["records"][w["relocations"]["pointer"][1]]
    # For each left fold the alternative harness registers the same unplaced body as this probe.
    rows = json.loads(Path(PROBE).with_name("records.json").read_text())["records"]
    row = next((r for r in rows if r["start"] == va), prior)
    check(prior["start"] == va and row["relocations"] == prior["relocations"] and
          row["source_body_sha256"] == src["body_sha256"], "registry source")
    target, frame = image.fdes[va], image.frame(va)
    check(w["component"] == "risk" and w["target"] == "node115" and
          target == row["fde"] and target["end"] == w["end"], "registry/FDE")
    body = image.body(va, frame["range"])
    check(sha(body) == w["target_body_sha256"], "target body")
    # Select by complete unplaced STT_FUNC hash. The four 481-byte folds share an LSDA.
    (name, o, symbols, sh), = [
        (name, obj, names, index) for name, obj in objects.items()
        for names, index, at, size in obj.functions()
        if at == 0 and size == len(body) == src.get("length", len(body)) == len(obj.section(index))
        and sha(obj.section(index)) == src["body_sha256"]]
    code, fields = o.body(sh, 0, len(body))
    rels = sorted(o.relocations(sh).items())
    check([dict(offset=p, width=4, kind=k, addend=a) for p, (k, _, a) in rels] ==
          row["relocations"] and all(k in (2, 4, 9) and a == -4 for _, (k, _, a) in rels),
          "text RELA")
    check(uc.same_code(code, fields, body), "outside RELA")
    dests = [va+p+4+disp(body, p) for p, _ in rels]
    check(list(map(hex, dests)) == row["linked_operands"], "linked operands")
    unwraps, nav = [], {}
    for i, dest in enumerate(dests):
        if dest == UNWRAP:
            pos, (kind, sym, _) = rels[i]
            check(kind == 9 and o.symbol(sym).endswith("option13unwrap_failed")
                  and rels[i-1][0] == pos-6 and rels[i-1][1][0] == 2
                  and body[pos-9:pos-6] == b"\x48\x8d\x3d" and body[pos-2:pos] == b"\xff\x15",
                  "unwrap pair")
            loc = dests[i-1]
            unwraps.append((hex(va+pos-2), hex(loc)))
            if loc in LOCATIONS[:2]:
                nav[hex(loc)] = navigation(image, objects, o.symbol(rels[i-1][1][1]), loc)
    check([loc for _, loc in unwraps] == list(map(hex, LOCATIONS)), "unwrap order")

    compiled = o.frame(sh, 0)
    check(not uc.differences(compiled, frame) and compiled["range"] == len(body), "unwind fields")
    eh, start, end, (cie, _), base = o._sites[sh, 0]
    fde, rel = o.section(eh)[start:end], o.relocations(eh)
    check({p-start for p in rel if start <= p < end} == {8, 17}
          and o.place(rel[start+8]) == (sh, 0) and start+4-disp(fde, 4) == base, "FDE links")
    tab, offset = o.place(rel[start+17])
    check(offset == 0 and o.section_name(tab).startswith(".gcc_except_table.")
          and not o.relocations(tab), "LSDA link")
    lsda = compiled["lsda"]
    check(o.section(tab) == lsda + bytes(-len(lsda) % 4), "object LSDA padding")
    slot, slot_at = o.place(rel[base+19])
    kind, sym, add = o.relocations(slot)[slot_at]
    check((kind, o.symbol(sym), add) == (1, "rust_eh_personality", 0) and
          image.cies[target["cie"]]["personality_slot"] == PERSONALITY, "personality chain")

    # Use the prior packet's layout only. All other bytes come from the compiler.
    c, f, t = (row["fde"][key] for key in ("cie", "fde", "lsda"))
    pc, pf = bytearray(cie), bytearray(fde)
    pack_into("<i", pc, 19, PERSONALITY-(c+19))
    pack_into("<I", pf, 4, f+4-c)
    pack_into("<i", pf, 8, va-(f+8))
    pack_into("<i", pf, 17, t-(f+17))
    raw_cie, raw_fde = image._record_bytes(c), image._record_bytes(f)
    pos = image._offset(".gcc_except_table", t)
    raw_table = image.data[pos:pos+len(lsda)]
    check(pc == raw_cie and pf == raw_fde and lsda == raw_table, "placed records")
    decoded = sites(raw_table, body, va)
    off = decoded["rows"][1][0]
    swapped = bytearray(body)
    pack_into("<i", swapped, off+3, LOCATIONS[0]-(va+off+7))
    check(uc.same_code(code, fields, swapped), "swap must survive code mask")
    controls = [reject("swap 95:51 for 94:52", lambda: sites(lsda, swapped, va), "protected Location"),
                reject("replace landing ud2", lambda: sites(lsda, body[:-2]+b"\x90\x90", va), "landing pad")]
    if len(code) == 481:
        others = [obj.body(idx, at, size) for obj in objects.values()
                  for _, idx, at, size in obj.functions() if size == 481 and obj.section(idx) != code]
        check(len(others) == 3, "other fold candidates")
        for candidate, mask in others:
            check(not uc.same_code(candidate, mask, body), "wrong fold survived")
            controls.append("wrong fold " + sha(candidate)[:16])
    # These four mutations are in the compiler object, after target authentication.
    for label, section, position, field in [
            ("CFA opcode", eh, start+21, "cfa"), ("CIE return register", eh, base+16, "cie"),
            ("protected length", tab, 11, "lsda"), ("landing offset", tab, 12, "lsda")]:
        altered = bytearray(o.data)
        altered[o.sh[section][4]+position] ^= 1
        changed = uc.Object(bytes(altered)).frame(sh, 0)
        check(uc.differences(changed, frame) == [field], label)
        controls.append(label)
    links = {str(k):[rel[k][0], o.symbol(rel[k][1]), rel[k][2]]
             for k in (base+19, start+8, start+17)}
    return dict(va=hex(va), registry=w["id"], function=row["function"], caller=caller(image, row),
                object=name, symbol=symbols, source_sha256=sha(code), target_sha256=sha(body),
                size=len(body), raw_equal=sum(x == y for x, y in zip(code, body)),
                non_relocation_equal=len(body)-4*len(fields), fields=fields, unwraps=unwraps, navigation=nav,
                cie_va=hex(c), fde_va=hex(f), lsda_va=hex(t), object_eh_offsets=[base, start],
                eh_rela=links, object_frame_is_last=end == len(o.section(eh)),
                lsda_section=o.section_name(tab), object_cie=cie.hex(), object_fde=fde.hex(),
                object_lsda=o.section(tab).hex(), placed_cie=pc.hex(), placed_fde=pf.hex(),
                target_cie=raw_cie.hex(), target_fde=raw_fde.hex(), target_lsda=raw_table.hex(),
                sites=decoded, result="equal", record=frame_digest(compiled),
                fde_bytes=len(fde), lsda_bytes=len(lsda), rejected=controls)


def references(image):
    relocs, locations, headers = {}, {}, {}
    data = image.data
    section = image.secs[".rela.dyn"]
    for pos in range(section["offset"], section["offset"]+section["size"], 24):
        slot, kind, addr = unpack_from("<QQq", data, pos)
        if slot in (*LOCATIONS, PERSONALITY, UNWRAP, 0x64e8ba8, 0x64e9508):
            check(kind == 8 and slot not in relocs, "expected unique RELATIVE")
            relocs[slot] = dict(offset=hex(pos), raw=data[pos:pos+24].hex(), addend=hex(addr))
    check(len(relocs) == 7 and relocs[PERSONALITY]["addend"] == "0x5cad7b0"
          and relocs[UNWRAP]["addend"] == "0x1680c10", "runtime slots")
    for slot, suffix, line, column in zip(LOCATIONS, ("btree/navigate.rs", "btree/navigate.rs",
                                                   "clearinghouse/margin_table.rs"), (94, 95, 145), (52, 51, 105)):
        pos = image._offset(".data.rel.ro", slot)
        zero, size, ln, col = unpack_from("<QQII", data, pos)
        text = image._offset(".rodata", int(relocs[slot]["addend"], 16))
        path = data[text:text+size].decode()
        check((zero, ln, col) == (0, line, column) and path.endswith(suffix), "Location payload")
        locations[hex(slot)] = dict(raw=data[pos:pos+24].hex(), path=path, line=ln, column=col)
    s = image.secs[".eh_frame_hdr"]
    h, base = s["offset"], s["address"]
    check(data[h:h+4] == bytes([1, 27, 3, 59]) and
          base+4+disp(data, h+4) == image.secs[".eh_frame"]["address"], "header encoding")
    for i in range(unpack_from("<I", data, h+8)[0]):
        pos = h+12+i*8
        va = base + disp(data, pos)
        if va in STARTS:
            check(va not in headers and base+disp(data, pos+4) == image.fdes[va]["fde"], "header FDE")
            headers[va] = dict(va=hex(base+pos-h), raw=data[pos:pos+8].hex())
    check(len(headers) == len(STARTS), "header coverage")
    return dict(relatives={hex(k):v for k,v in relocs.items()}, locations=locations,
                headers={hex(k):v for k,v in headers.items()})


def main():
    os.chdir(ROOT)
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(WORK.resolve()), CARGO_BUILD_JOBS="1", CARGO_NET_OFFLINE="true")
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    image = uc.load_target()
    check(uc.TARGET == NODE and sha(image.data) == SHA, "node digest")
    print(HERE.name, NODE, SHA, flush=True)
    print(" ".join(BUILD), "--out-dir <private build directory>", flush=True)
    version = subprocess.check_output(BUILD[:2]+["-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
          "host: x86_64-unknown-linux-gnu" in version, "compiler version")
    blobs = build()
    check(blobs == build(), "object rebuild drift")
    objects = {name:uc.Object(blob) for name, blob in blobs.items()}
    print("Two independent builds identical,", len(blobs), "objects each")
    registry = json.loads(Path("research/byte-windows/fp-risk.json").read_text())["windows"]
    rows = [compare_one(image, objects, w) for w in registry if w["start"] in STARTS]
    check(sorted(r["va"] for r in rows) == sorted(map(hex, STARTS)), "registry windows")
    inputs = [Path(PROBE), *(Path("src/clearinghouse/src")/(m+".rs") for m in
              ("margin_tiers", "margin_resolver", "margin_owned", "margin_user_state", "position_summary", "margin_comparison"))]
    report = dict(packet=HERE.name, target=NODE, target_sha256=SHA, compiler=version, build=BUILD,
                  sources={str(p):sha(p.read_bytes()) for p in inputs},
                  objects={name:sha(data) for name,data in blobs.items()}, **references(image), records=rows)
    bulk = Path("research/work-items/RE-002-node115-unwind-comparison")
    keys = {f"{s:x}" for s in STARTS}
    with (bulk/"results.tsv").open() as stream:
        ledger = {cols[0]:cols[1:3] for line in stream if (cols := line.split()) and cols[0] in keys}
    missing = {s for line in (bulk/"open.tsv").read_text().splitlines()
               if line.startswith(("RE-007-node115-margin-consumers\t", "RE-007-node115-margin-comparison\t"))
               and line.split()[1] == "not-built" for s in line.split()[5:]}
    for r in rows:
        key = r["va"][2:]
        if key in missing:
            check(key not in ledger, "overlapping bulk results")
            r["baseline"] = "not-built"
        else:
            r["baseline"], r["prior_record"] = ledger[key]
            if r["baseline"] == "padding":
                check(key == "37c1b60" and not r["object_frame_is_last"], "padding candidate")
                old = image.frame(int(key, 16)).copy()
                old["cfa"] += bytes(4)
                check(frame_digest(old) == r["prior_record"], "prior padding digest")
            else:
                check(r["baseline"] == "equal" and r["record"] == r["prior_record"], "prior equal")
        print(r["va"], r["function"], "equal", r["fde_bytes"], "FDE bytes,", r["lsda_bytes"],
              "LSDA bytes, call", r["sites"]["call"], "-> pad", r["sites"]["landing"], r["record"])
    report["totals"] = {}
    for group in ("not-built", "padding", "equal", "all"):
        subset = [r for r in rows if group == "all" or r["baseline"] == group]
        report["totals"][group] = dict(windows=len(subset), **{key:sum(r[key] for r in subset)
            for key in ("size", "raw_equal", "non_relocation_equal", "fde_bytes", "lsda_bytes")})
    for group, totals in report["totals"].items():
        print(group, totals)
    print(sum(len(r["rejected"]) for r in rows), "controls rejected")
    raw = (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    if sys.argv[1:] == ["--emit"]:
        (WORK/"records.json").write_bytes(raw)
    else:
        check(len(sys.argv) == 1 and raw == (HERE/"records.json").read_bytes(), "record drift")
    print("records.json", sha(raw))


if __name__ == "__main__":
    main()
