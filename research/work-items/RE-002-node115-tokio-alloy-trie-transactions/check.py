"""RE-002. Resolve Alloy transaction decoder fields and the EIP-4844 fee helper."""
import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Use Python without -O")

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-roots/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "3b482483781565c74ae1c2a46c5fc9c30143fe6e2cda979e0a02f0746bd95822"
spec = importlib.util.spec_from_file_location("roots", CHECK)
roots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(roots)
helpers, update, vt, infer, link = roots.helpers, roots.update, roots.vt, roots.infer, roots.link
def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "a6a069290bc88086cc956f588c74d6b246cf1c00c5b73cff98a1ae7794b1b310"))
    for items in rows.values():
        for item in items:
            u = item["start"]
            assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
    return {name:[r["start"] for r in items] for name, items in rows.items()}


LEGACY = WORK / "RE-002-legacy-bytes-abi"
EIPS = WORK / "RE-002-node115-data-equal-functions"


def compiler(folder):
    paths = sorted(folder.glob("hl_i3929_alloy_bin-*.o"))
    rows = vt.objects(paths, lambda n: 1 if "RlpEcdsaDecodableTx" in n else None)
    units = {}
    for role, token, size in (("auth", "TxEip7702", 1493), ("blob", "TxEip4844", 1569)):
        units[role], = [(m, c) for m, c in rows if token in m["symbol"] and len(c) == size]
    old = json.loads(vt.get(LEGACY/"records.json", "fbdb70958533fd31be103ffba36533d9171d65914e07bb31728e3554a1f2162f"))
    legacy = vt.get(LEGACY/"bodies.bin", "987d2309dfa7f19278263839462895bcc579a58059ffe8797c6e53017cd188c7")
    for role, i in (("signed", 0), ("legacy", 1), ("vrs", 2), ("kind", 4)):
        entry = old["records"][i]
        assert entry["variant"] == "jem"
        code = legacy[entry["source_offset"]:][:entry["source_length"]]
        assert vt.digest(code) == entry["source_body_sha256"]
        fields = [{k:r[k] for k in ("kind", "addend", "offset", "symbol")} | {"width":4}
                  for r in entry["relocations"]]
        units[role] = dict(symbol=entry["symbol"], relocations=fields), code
    m, c = units["signed"]
    again, = [(a, b) for a, b in rows if "TxLegacy" in a["symbol"] and len(b) == len(c)]
    assert again[1] == c and vt.bare(again[0]["relocations"]) == vt.bare(m["relocations"])
    earlier = json.loads(vt.get(EIPS/"windows.json", "296c4d8364a3c059b6d866253016f083dabc160043fb52e1fbbe4e74ccc6997c"))
    bodies = vt.get(EIPS/"bodies.bin", "0119d1ecafbefcf3d401557cb12ca787fc6a50521937c40531eb515d4bc40908")
    a, b = [m for m in earlier["windows"] if "fake_exponential" in m["symbol"]]
    assert a["symbol"] == b["symbol"] and a["relocations"] == b["relocations"]
    code = bodies[a["offset"]:][:4108]
    assert bodies[b["offset"]:][:4108] == code and vt.digest(code) == a["body_sha256"] == b["body_sha256"]
    # Only relocation type, offset and addend were preserved. Identify
    # these fields by their offsets without attributing compiler names.
    fields = [dict(offset=f["offset"], addend=f["addend"], kind=f["type"],
                   width=4, symbol="unnamed_"+str(f["offset"])) for f in a["relocations"]]
    units["fee"] = dict(symbol=a["symbol"], relocations=fields), code
    return units


def mappings(t, units):
    locations = update.descriptors(t)

    def find(path, line, col):
        return sorted(u for u, d in locations.items() if update.matches(d, (path, line, col)))

    legacy = b"alloy-consensus/src/transaction/legacy.rs"
    add, = find(legacy, 208, 12)
    sub, = find(legacy, 211, 22)
    assert sub == add+24
    rm = find(b"ruint/src/bytes.rs", 257, 13)
    rp = find(b"ruint/src/bytes.rs", 259, 13)
    assert len(rm) == 9 and rp == [p+24 for p in rm]
    idx = next(i for i, p in enumerate(rm) if p > sub)
    parity, = infer.aligned(t, b"invalid parity value", 1)
    div = find(b"alloy-eips/src/eip4844/mod.rs", 491, 5)
    mul = find(b"ruint/src/algorithms/mul.rs", 73, 24)
    divide = list(infer.aligned(t, b"attempt to divide by zero", 1))
    mids = list(infer.aligned(t, b"mid > len", 1))
    assert (len(div), len(mul), len(divide)) == (3, 6, 4)
    places = []
    for i in (0,-1):
        step = next(p for p in mul if p > div[i])
        mid = next(p for p in mids if p > divide[i])
        places.append({4061:mid, 4068:step, 4086:divide[i], 4093:div[i]})
    # The two terminal panic sites use the odd tagged string lengths
    # 2*9+1 and 2*25+1. Verify them on the retained compiler body.
    fee = units["fee"][1]
    for p, n in ((4079, 9), (4104, 25)):
        assert fee[p-7:p] == b"\xbe" + struct.pack("<I", 2*n+1) + b"\xff\x15"
    return {"add":add, "sub":sub, "index":idx, "minus":rm, "plus":rp,
            "parity":parity, "places":places, "divisions":div, "multiplications":mul}


def resolve(t, folder):
    units = compiler(folder)
    local = anchors(t)
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    assert len(hits["fee"]) == 2
    for role, sites in hits.items():
        assert role == "fee" or len(sites) == 1, (role, sites)
    bases, slots, imports, resume = infer.bindings(t)
    known = {k:bases[k] for k in ("handle_error", "panic_in_cleanup", "_rjem_je_malloc")}
    for k in ("panic_const_add_overflow", "panic_const_sub_overflow"):
        known[k], = update.anchors(t)[k]
    notes = mappings(t, units)
    notes["sites"] = hits
    plan, sources = [], []
    for role, (m, code) in units.items():
        for rank, u in enumerate(hits[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token, p, alt = f["symbol"], f["offset"], None
                if token in imports:
                    assert token == "memcpy" and f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                if token == "_Unwind_Resume":
                    addr, basis = resume, "PLT"
                elif role == "fee":
                    if p in (2749,3956,4079,4104):
                        basis = "divide" if p < 4000 else "panic"
                        addr, = local[basis]
                        alt, = local["panic" if basis == "divide" else "divide"]
                    else:
                        addr, basis = notes["places"][rank][p], "panic payload"
                        alt = notes["places"][1-rank][p]
                elif f["kind"] == 2:
                    if role == "signed":
                        basis = {999:"add", 1014:"sub"}[p]
                        addr, alt = notes[basis], notes["sub" if basis == "add" else "add"]
                    elif role == "legacy":
                        basis = {2056:"minus", 2069:"plus"}[p]
                        addr, alt = notes[basis][notes["index"]], notes[basis][notes["index"]-1]
                    else:
                        assert role == "vrs" and p == 408
                        addr, basis = notes["parity"], "parity"
                elif "drop_in_place" in token or "alloy_rlp..decode..Decodable" in token:
                    if "TxKind" in token:
                        addr, basis = hits["kind"][0], "kind"
                    else:
                        if "drop_in_place" in token:
                            assert "AccessList" in token
                            basis = "drop"
                        elif "u64$u20$as" in token:
                            basis = "u64"
                        elif "u128$u20$as" in token:
                            basis = "u128"
                        elif "ruint..Uint" in token:
                            basis = "short" if role == "vrs" else "wide"
                        elif "bytes_..Bytes" in token:
                            basis = "bytes"
                        else:
                            assert "vec..Vec" in token
                            basis = {902:"list", 1024:"tail", 1078:"tail"}[p]
                        pool = local[basis]
                        group = {"auth":0, "blob":1, "legacy":2, "vrs":0}[role]
                        addr = pool[group]
                        if len(pool) > 1:
                            alt = pool[(group+1)%len(pool)]
                elif "17rlp_decode_fields" in token:
                    addr, basis = hits["legacy"][0], "legacy"
                elif "14decode_rlp_vrs" in token:
                    addr, basis = hits["vrs"][0], "vrs"
                elif "4from17h" in token:
                    addr, basis = local["from"][0], "from"
                else:
                    basis, = [k for k in known if k in token]
                    addr = known[basis]
                if f["kind"] == 9:
                    f["got_value"] = addr
                    addr, = slots[addr]
                    if alt is not None:
                        f["other_value"] = alt
                        alt, = slots[alt]
                if alt is not None:
                    assert addr != alt
                    f["other_address"] = alt
                f.update(address=addr, basis=basis)
                row["fields"].append(f)
            plan.append(row)
            sources.append(code)
    plan, sources = zip(*sorted(zip(plan, sources), key=lambda row: row[0]["start"]))
    return list(plan), list(sources), notes


def verify(folder, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), infer.TARGET)
    plan, sources, notes = resolve(t, folder)
    out.mkdir(parents=True, exist_ok=False)
    actual, wrong = link(out / "placed", plan, sources)
    cycle = deepcopy(plan)
    alternatives = set()
    for row in cycle:
        for f in row["fields"]:
            if "other_address" in f:
                f["address"] = f["other_address"]
                if "other_value" in f:
                    f["got_value"] = f["other_value"]
                alternatives.add((row["start"], f["offset"]))
    shifted, _ = link(out / "pool", cycle, sources)
    total = raw = 0
    kinds = Counter()
    for row, source, code, bad, other in zip(plan, sources, actual, wrong, shifted, strict=True):
        u = row["start"]
        native = t.body(u)
        before = vt.compare(source, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        print(row["role"], before["raw_equal_bytes"], "->", after["raw_equal_bytes"], "/", len(code),
              "fields", len(row["fields"]), "remaining", after["raw_difference_offsets"])
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and not after["relocation_bytes"]
        assert all(t.read(t.text, u+delta, len(code)) != code for delta in (-1,1))
        changed = bytearray(code)
        for i in range(len(code)):
            changed[i] ^= 1
            assert changed != native
            changed[i] ^= 1
        for field in row["fields"]:
            p = field["offset"]
            assert bad[p:p+4] != native[p:p+4]
            assert (other[p:p+4] != native[p:p+4]) == ((u, p) in alternatives)
            kinds[field["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   displaced=vt.compare(bad, native, []), rotated=vt.compare(other, native, []))
        total += len(code)
        raw += before["raw_equal_bytes"]
    assert (len(plan), total, sum(kinds.values())) == (8, 15856, 77)
    print("Original", raw, "linked", total, "/", total, "no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected", total, "byte flips,", len(plan)*2, "shifted starts,", sum(kinds.values()),
          "displaced fields,", len(alternatives), "alternative destinations")
    report = dict(target_sha256=infer.TARGET, pools=notes, functions=plan,
                  byte_flips=total, shifted_starts=len(plan)*2, displaced_fields=sum(kinds.values()),
                  rotated_fields=len(alternatives))
    (out/"raw-symbols.json").write_bytes(json.dumps(report, indent=2, sort_keys=True).encode()+b"\n")
    # Symbol presentation only. No code or relocation is changed.
    for row in plan:
        for item in [row, *row["fields"]]:
            item["symbol"] = re.sub(r"\.llvm\.[0-9]+$", "", item["symbol"])
    return {"input.bin": b"".join(sources), "linked.bin": b"".join(actual),
            "links.json": json.dumps(report, separators=(",", ":"), sort_keys=True).encode() + b"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.objects, args.output).items():
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(vt.digest(data), name)
