"""Issue #3912, RE-005. Match and replay the owned #115 action readers, all offline."""
import argparse
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
# Existing object reader, complete FDE decoder and LSDA comparator.
Q = runpy.run_path(str(HERE.parent / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image = (Q[k] for k in ("R", "U", "OBJ", "frames", "image"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Size, object directory, action type, selector (None for byte-sequence visitors).
CASES = {
    0x18138b0: (1113, "broadcaster", "DelayedAction", None),
    0x47eafa0: (1407, "id", "DelayedAction", None),
    0x2f98810: (1209, "delayed", "DelayedAction", None),
    0x399b640: (2246, "content", "EvmRawTxAction", 8),
    0x3a14ee0: (2941, "content", "EvmRawTxAction", 8),
    0x3a651e0: (6515, "content", "SetGlobalAction", 25),
    0x3b5c2e0: (1087, "content", "SpotDeployAction", 27),
    0x3b5e6b0: (1087, "content", "UserOutcomeAction", 79),
}
# Action decoder, 92-way branch table, selector -> E8 VA. Only active cases are claimed.
TABLES = {
    0x36b6980: (0x79a23c, {8: 0x36b8124, 27: 0x36b71ad, 79: 0x36b6bba}),
    0x36b8c90: (0x79a3ac, {8: 0x36ba38c, 25: 0x36b9b59}),
    0x36baef0: (0x79a51c, {8: 0x36bc68f, 27: 0x36bb718, 79: 0x36bb125}),
    0x36bd1f0: (0x79a68c, {8: 0x36be98f, 27: 0x36bda18, 79: 0x36bd425}),
    0x36bf4f0: (0x79a880, {8: 0x36c1318, 25: 0x36c0aa9}),
}
# The two EvmRawTxAction instances differ in their error representation.
ERRORS = {0x36b8c90: "serde_json", 0x36bf4f0: "serde_json"}
FIELDS = {8: ["data"], 25: ["pxs", "externalPerpPxs", "usdtUsdcPx", "nativePx"]}
DELAYED = {
    0x18138b0: (0x18edd30, 0x18eeffe, 0x1813973, 0x2bd8480),
    0x2f98810: (0x31ed0f0, 0x31ee3be, 0x2f988e3, 0x36bd1f0),
    0x47eafa0: (0x4acfff0, 0x4ad12be, 0x47eb03f, 0x4e11020),
}
GOT = {
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab),
    0x64df508: ("memcpy", None),
    0x64df520: ("panic_const_add_overflow", 0x1681da0),
    0x64df770: ("expect_failed", 0x1680bd0),
    0x64dfed0: ("Unexpected", 0x5c4f380),
    0x64e0910: ("invalid_value", 0x5c54c30),
}


# Independent pointer-and-length controls for the two externally tagged enums.
# The matching body takes the Content, not this table, as its input.
ENUMS = {
    0x3b5c2e0: (0x3b5c49b, 0x3b3a5a0, 0x10, 0x643f048, [
        "registerToken", "registerToken2", "userGenesis", "genesis", "registerSpot",
        "registerHyperliquidity", "requestEvmContract", "setFullName", "setTokenAnnotation",
        "setDeployerTradingFeeShare", "setDeployerLabel", "enableFreezePrivilege", "freezeUser",
        "revokeFreezePrivilege", "enableQuoteToken", "disableQuoteToken"]),
    0x3b5e6b0: (0x3b5e86b, 0x3b49960, 3, 0x643fa38, [
        "splitOutcome", "mergeOutcome", "mergeQuestion", "negateOutcome"]),
}


def variant_names(at, n):
    return [image.at(image.pointers[p], struct.unpack("<Q", image.at(p + 8, 8))[0]).decode()
            for p in range(at, at+16*n, 16)]


def call(parent, pc, child):
    assert parent <= pc and pc + 5 <= image.ends[parent]
    assert image.at(pc, 1) == b"\xe8" and image.operand(pc, 1) == child


def xrefs(a):
    _, _, name, slot = CASES[a]
    if slot is None:
        owner, pc, inner, target = DELAYED[a]
        call(owner, pc, a)
        call(a, inner, target)
        return [[owner, pc], [a, inner, target]]
    if a in ENUMS:
        pc, target, tag, at, variants = ENUMS[a]
        call(a, pc, target)
        assert variant_names(at, len(variants)) == variants
        assert image.body(a).count(struct.pack("<Q", (1 << 63) | tag)) == 3
    out = []
    for parent, (table, slots) in TABLES.items():
        if slot not in slots:
            continue
        error = ERRORS.get(parent, "rmp_serde")
        if (a in (0x399b640, 0x3a651e0)) != (error == "serde_json"):
            continue
        pc = slots[slot]
        entry = table + struct.unpack("<i", image.at(table + 4 * slot, 4))[0]
        call(parent, pc, a)
        assert parent < entry < pc
        if slot in FIELDS:
            fields = FIELDS[slot]
            assert pc - entry == 33
            assert image.at(entry, 3) == b"\x48\x8d\x15" and image.at(entry+7, 3) == b"\x4c\x8d\x05"
            assert image.at(entry+22, 11) == b"\xb9"+struct.pack("<I", len(name))+b"\x41\xb9"+struct.pack("<I", len(fields))
            d = image.operand(entry, 3)
            assert image.at(d, len(name)) == name.encode()
            encoded = [s.encode().hex() for s in fields]
            assert R.refers(image, entry, 10, ("strings", encoded))
            assert not R.refers(image, entry, 10, ("strings", ["00"] + encoded[1:]))
        else:
            assert pc - entry == 8
        out.append([parent, table, slot, entry, pc])
    assert len(out) == (2 if a in (0x399b640, 0x3a651e0) else 3)
    return out


@lru_cache(None)
def demangle(symbol):
    name = subprocess.check_output(["c++filt", "-s", "rust", symbol], text=True).strip()
    # Symbol spelling only. No changes to source bytes or masks.
    return re.sub(r"\[[0-9a-f]{1,16}\]|::h[0-9a-f]{16}(?=\.|$)|\.llvm\.\d+$", "", name)


def objects(folder):
    byname = defaultdict(list)
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for sym, body, fields in R.read_object(path)[0]:
            byname[sym].append((body, fields, path))
    return byname


def helper(funcs, symbol, dst):
    # Dependencies and callees are an audit, never additional claimed bodies.
    name = demangle(symbol)
    rec = {"symbol": name}
    if dst is None or dst not in image.ends:
        rec["status"] = "external"
        return rec
    target = image.body(dst)
    rec.update(target_size=len(target), target=R.digest(target))
    found = funcs.get(symbol, [])
    if not found and symbol.startswith("unlikely._"):
        found = funcs.get(symbol[len("unlikely."):], [])
    if len(found) != 1:
        rec["status"] = "not unique" if found else "absent"
        return rec
    source, refs, _ = found[0]
    rec.update(source_size=len(source), source=R.digest(source))
    if len(source) != len(target):
        rec["status"] = "size"
        return rec
    result = R.compare(source, target, [r for r, _ in refs])
    rec.update(fixed_differences=result["non_relocation_difference_offsets"])
    checks = Counter(R.refers(image, dst, r["offset"], v) for r, v in refs)
    rec.update(checked=checks[True], bad=checks[False], unresolved=checks[None])
    rec["status"] = "code" if not result["relocation_qualified"] else ("data" if checks[False] else "fixed")
    return rec

def collect(folder, a, funcs):
    n, build, name, slot = CASES[a]
    matches = [x for x in R.read_objects(folder)
               if len(x[1]) == n and name in x[0] and R.compare(
                   x[1], image.body(a), [r for r, _ in x[2]])["relocation_qualified"]]
    (sym, body, fields), = matches
    (original, _, path), = funcs[sym]
    (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(
        OBJ.Object(path.read_bytes()), {n}) if x[0] == sym]
    assert original == raw == body and lsda
    data = Q["data_refs"](folder, sym, [r["offset"] for r, (k, _) in fields if k == "data"])
    operands, callees = [], {}
    for r, (kind, value) in fields:
        off = r["offset"]
        address = image.operand(a, off)
        dst, symbol = None, None
        if kind == "symbol":
            symbol = value
            value = demangle(value)
            dst = image.pointers.get(address) if r["kind"] == 9 else address
        elif kind == "data":
            value = data[str(off)]
            if len(value) == 2:
                symbol = value[1]
                value[1] = demangle(symbol)
                dst = image.pointers[address + 24]
        if symbol is not None:
            callee = helper(funcs, symbol, dst)
            assert callees.setdefault(str(address), callee) == callee
        operands.append([address, kind, value])
    rel = [r for r, _ in fields]
    fr = frames.get(a)
    record = dict(start=a, end=a+n, name=name, build=build, symbol=demangle(sym),
                  source_body_sha256=R.digest(body), target=R.digest(image.body(a)), fde=fr["fde"],
                  cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), xrefs=xrefs(a),
                  result=R.compare(body, image.body(a), rel), relocations=rel,
                  operands=operands, callees=callees)
    return record, body


def rebuild(root):
    pool, records = bytearray(), []
    for mode in sorted({r[1] for r in CASES.values()}):
        folder = root / mode
        funcs = objects(folder)
        for a in sorted(CASES):
            if CASES[a][1] != mode:
                continue
            record, body = collect(folder, a, funcs)
            record["source_offset"] = len(pool)
            pool += body
            records.append(record)
        del funcs
    return dict(target_sha256=SHA, records=records), bytes(pool)


def operand(record, r, ref):
    a = record["start"]
    address, kind, value = ref
    off = r["offset"]
    assert image.operand(a, off) == address
    assert r["width"] == 4 and r["kind"] in (2, 4, 9)
    assert r["addend"] == -4 or (a == 0x3a651e0 and kind == "table" and r["addend"] in (56, 72, 88))
    if kind in ("strings", "table", "bytes"):
        assert r["kind"] == 2 and R.refers(image, a, off, (kind, value))
        return kind
    if kind == "data":
        assert r["kind"] == 2 and r["addend"] == -4
        data = bytes.fromhex(value[0])
        assert image.at(address, len(data)) == data
        if len(data) == 24:
            _, path, line, col = value
            assert data[8:] == struct.pack("<QII", len(path), line, col)
            assert image.at(image.pointers[address], len(path)) == path.encode()
            return "location"
        assert len(data) == 32
        symbol, dst, category = value[1], image.pointers[address + 24], "vtable"
        assert dst in image.ends
    else:
        assert kind == "symbol"
        symbol = value
        if r["kind"] == 9:
            expected, dst = GOT[address]
            assert expected in symbol and image.pointers.get(address) == dst
            category = "GOT"
        else:
            dst = address
            if symbol == "_Unwind_Resume":
                assert dst == 0x63f0a50
            else:
                assert dst in image.ends
            if r["kind"] == 4:
                assert image.at(a+off-1, 1) in (b"\xe8", b"\xe9")
            category = "direct" if r["kind"] == 4 else "function pointer"
    c = record["callees"][str(address)]
    assert c["symbol"] == symbol
    if dst in image.ends:
        assert c["target_size"] == len(image.body(dst)) and c["target"] == R.digest(image.body(dst))
    else:
        assert c["status"] == "external"
    return category


def check(doc, pool):
    assert R.digest(image.data) == SHA == doc["target_sha256"]
    assert sorted(w["start"] for w in doc["records"]) == sorted(CASES)
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        m, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
              if r["r_offset"] == 0x64df508]
        assert m["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(m["r_info_sym"]).name == "memcpy"
    print(HERE.name, "Linux x86-64 node #115", SHA)
    raw = fixed = count = 0
    for w in doc["records"]:
        a = w["start"]
        n, mode, name, slot = CASES[a]
        assert (w["end"], w["name"], w["build"], w["source_offset"]) == (a+n, name, mode, count)
        assert image.ends[a] == a+n and w["xrefs"] == xrefs(a)
        assert name in w["symbol"]
        if slot is None:
            assert "visit_seq" in w["symbol"]
        else:
            assert "ContentDeserializer" in w["symbol"] and "deserialize" in w["symbol"]
            assert ERRORS.get(w["xrefs"][0][0], "rmp_serde") in w["symbol"]
        b, target = pool[count:count+n], image.body(a)
        assert R.digest(b) == w["source_body_sha256"] and R.digest(target) == w["target"]
        fr = frames.get(a)
        cie, cfi, lsda = [bytes.fromhex(w[k]) for k in ("cie", "cfi", "lsda")]
        assert fr["size"] == n and fr["fde"] == w["fde"]
        assert U.compare(fr, frames.read, cie, cfi, lsda) == 0
        fields = w["relocations"]
        res = R.compare(b, target, fields)
        assert res == w["result"] and res["relocation_qualified"]
        counts = Counter(operand(w, r, v) for r, v in zip(fields, w["operands"], strict=True))
        assert not R.compare(bytes([b[0]^1])+b[1:], target, fields)["relocation_qualified"]
        try:
            U.compare(fr, frames.read, cie, cfi, lsda[:-1]+bytes([lsda[-1]^1]))
        except Exception:
            pass
        else:
            raise AssertionError("damaged LSDA accepted")
        field, data = next((r, v) for r, v in zip(fields, w["operands"]) if v[1] == "strings")
        assert not R.refers(image, a, field["offset"], ("strings", ["00"]+data[2][1:]))
        for field, (_, kind, values) in zip(fields, w["operands"]):
            if kind == "table":
                bad = values.copy()
                bad[0] += 1
                assert not R.refers(image, a, field["offset"], ("table", bad))
        raw += res["raw_equal_bytes"]
        fixed += res["non_relocation_bytes"]
        count += n
        print(hex(a), hex(fr["fde"]), name, n, "raw", res["raw_equal_bytes"],
              "fixed", res["non_relocation_bytes"], "CFI equal, LSDA", len(lsda), dict(counts))
        print("  helper destinations by result", dict(sorted(Counter(
            c["status"] for c in w["callees"].values()).items())))
    assert count == len(pool)
    with (HERE / "negative.tsv").open() as f:
        controls = list(csv.DictReader(f, delimiter="\t"))
    assert len(controls) == 5 and len({c["address"] for c in controls}) == 5
    for control in controls:
        dst = int(control["address"], 16)
        target = image.body(dst)
        assert control["type"] == CASES[dst][2] and len(target) == int(control["target_bytes"])
        assert int(control["source_bytes"]) != len(target)
        assert control["target_sha256"] == R.digest(target)
        assert re.fullmatch("[0-9a-f]{64}", control["source_sha256"])
    print("five earlier extent mismatches retained")
    print("whole bodies", len(CASES), "raw", raw, "/", count, "fixed", fixed, "/", fixed)
    print("code, LSDA, jump-table and string corruption controls passed")

def candidate(doc):
    rows = []
    for i, w in enumerate(doc["records"]):
        a, n = w["start"], w["end"] - w["start"]
        if a == 0x3a651e0:  # Already registered upstream. Keep only an independent comparison here.
            continue
        label = w["name"] + (" byte-sequence visitor" if a in DELAYED else
                              (" JSON content reader" if "serde_json" in w["symbol"] else " MessagePack content reader"))
        evidence = REL + "/comparison.json"
        rows.append(dict(id=f"node115-aw-run1-{a:x}", label=f"{label} ({a:#x})",
                         component="action-wire", target="node115", start=a, end=a+n,
                         target_body_sha256=w["target"], source_kind="first-party clean-room rebuild",
                         source=dict(path=REL+"/bodies.bin", encoding="binary", offset=w["source_offset"],
                                     length=n, body_sha256=w["source_body_sha256"]),
                         boundary_basis="Whole #115 text FDE, direct caller, post-ThinLTO STT_FUNC, CIE/CFI and LSDA",
                         evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--candidate", type=Path)
    args = ap.parse_args()
    record, binary = HERE / "comparison.json", HERE / "bodies.bin"
    if args.write and not args.build:
        ap.error("--write requires --build")
    if args.build:
        doc, body = rebuild(args.build)
        data = json.dumps(doc, separators=(",", ":"), sort_keys=True)+"\n"
        if args.write:
            check(doc, body)
            record.write_text(data, encoding="utf-8")
            binary.write_bytes(body)
        else:
            assert data == record.read_text(encoding="utf-8") and body == binary.read_bytes()
            print("independent object replay agrees with the saved records")
    doc = json.loads(record.read_text(encoding="utf-8"))
    if not args.write:
        check(doc, binary.read_bytes())
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(doc), separators=(",", ":"))+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
