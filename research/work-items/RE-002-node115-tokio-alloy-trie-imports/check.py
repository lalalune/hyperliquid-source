"""RE-002. Link five Alloy transaction hash methods against node 115."""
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
    rows = json.loads(vt.get(HERE/"anchors.json", "120eeb583e5e4224c1ed61b96f3c29196b4ce2619e59b243532ee2ac5f45cb97"))
    for items in rows.values():
        for item in items:
            u = item["start"]
            assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
    return {name:[r["start"] for r in items] for name, items in rows.items()}


PRIOR = WORK / "RE-002-node115-tokio-alloy-imports"
ORDER = ("AUTH_LEFT", "AUTH_SOLO", "AUTH_RIGHT", "BLOB_FIRST", "BLOB_SECOND")
CONSENSUS = b"alloy-consensus/src/transaction/rlp.rs"
POSITIONS = {
    0x391: (b"keccak-asm/src/state.rs", 113, 40),
    0x50a: (CONSENSUS, 42, 13),
    0x517: (b"alloy-rlp/src/header.rs", 170, 9),
    0x524: (CONSENSUS, 62, 9),
    0x53f: (CONSENSUS, 42, 13),
}
# Each method length comes from the original BufMut compiler comparisons.
SLOTS = (0, *range(24,376,8))
LENGTHS = (21,15,82,18,79,106,174,74,74,86,82,82,86,82,82,
           83,81,81,83,81,81,89,86,86,89,86,86,102,96,96,
           102,96,96,139,129,129,139,129,129,93,89,89,96,89,89)


def compiler(version):
    data = vt.get(PRIOR/"bodies.bin", "3618fa1d696482437aa74a75c045c4aa6357fd546f6cc7bfc05ff67525005f68")
    meta = json.loads(vt.get(PRIOR/"local.json", "564579828f508317ce2248f152b91cc33bcacb31aae4a3c57e9ea79ed02bea66"))
    methods = meta["builds"][version]["limit200"]["methods"]
    objects = meta["inputs"]["builds"][version]["cases"]["limit200"]["objects"]
    units, offset = {}, 0
    for role in ORDER:
        m = methods[role]
        assert m["object_sha256"] == objects[m["object"]]
        auth = role.startswith("AUTH")
        assert m["family"] == ("tx_hash" if auth else "tx_hash_with_type")
        assert len(m["relocations"]) == 36 and m["length"] == (1389 if auth else 1386)
        assert all(f["width"] == 4 and f["addend"] == -4 for f in m["relocations"])
        code = data[offset:][:m["length"]]
        assert vt.digest(code) == m["body_sha256"]
        ref = meta["builds"]["1.11.1"]["limit200"]["methods"][role]
        assert vt.bare(ref["relocations"]) == vt.bare(m["relocations"])
        for v in ("1.11.1", "1.12.1", "1.12.2"):
            default = meta["builds"][v]["default"]["methods"][role]
            assert default["length"] < len(code)
        assert meta["builds"]["1.12.2"]["limit200"]["methods"][role]["length"] == len(code)-103
        units[role] = m, code
        offset += len(code)
    assert offset == len(data) and len({m["object"] for m, _ in units.values()}) == len(units)
    return units, methods


def bufmut(t):
    tables = {}
    for p, drop in t.rel.items():
        if t.frames.get(drop) != drop+21 or not t.dr["sh_addr"] <= p <= t.dr["sh_addr"]+t.dr["sh_size"]-376:
            continue
        if t.read(t.dr, p+8, 16) != struct.pack("<QQ", 24, 8):
            continue
        refs = [t.rel.get(p+k, 0) for k in SLOTS]
        if all(t.frames.get(u) == u+n for u, n in zip(refs, LENGTHS, strict=True)):
            assert t.rel[p+72] == t.rel[p+80]
            assert drop not in tables
            tables[drop] = p
    assert len(tables) == 14
    return tables


def locations(t):
    pool = update.descriptors(t)
    return {p:sorted(u for u, d in pool.items() if update.matches(d, key)) for p, key in POSITIONS.items()}


def resolve(t, version):
    units, methods = compiler(version)
    local = anchors(t)
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    tables = bufmut(t)
    loc = locations(t)
    bases, slots, imports, resume = infer.bindings(t)
    known = {k:bases[k] for k in ("handle_error", "_rjem_je_malloc", "_rjem_je_sdallocx",
                                  "KECCAK_ASM_SHA3_absorb", "KECCAK_ASM_SHA3_squeeze")}
    for key in ("panic_const_add_overflow", "panic_const_sub_overflow"):
        known[key], = update.anchors(t)[key]
    notes = dict(version=version, tables=tables, locations=loc, candidates=hits)
    plan, sources = [], []
    for role, (m, code) in units.items():
        kind, consumer = role.split("_")
        auth = kind == "AUTH"
        same = [k for k in ORDER if k.startswith(kind)]
        assert len(hits[role]) == len(same)
        u = hits[role][same.index(role)]
        # Use the nearest matching Vec<u8> drop after the text site.
        drop = min(ref for ref in tables if ref > u)
        table = tables[drop]
        rank = local["drop"].index(drop)
        assert rank == same.index(role) + int(not auth)
        assert t.rel[table+56] == local["put_slice"][rank]
        assert t.rel[table+72] == local["put_i8"][rank]
        other = (rank+1)%3
        alt_table = tables[local["drop"][other]]
        row = dict(role=f"trie_{kind.lower()}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                   object_sha256=m["object_sha256"], input_sha256=vt.digest(code), fields=[])
        for original in m["relocations"]:
            f = dict(original)
            token, alternate = f["symbol"], None
            if token in imports:
                assert token in ("memcpy", "memset") and f["kind"] == 9
                f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                row["fields"].append(f)
                continue
            if token == "_Unwind_Resume":
                addr, basis = resume, "PLT"
            elif token == methods["uint"]["symbol"]:
                addr, basis = local["uint"][0], "uint"
            elif "do_reserve_and_handle" in token:
                assert token.removeprefix(".text.unlikely.") == methods["RESERVE_"+consumer]["symbol"]
                addr, basis = local["reserve"][rank], "reserve"
                alternate = local["reserve"][other]
            elif "rlp_encode_fields" in token or "rlp_encoded_fields_length" in token:
                field = "rlp_encode_fields" if "rlp_encode_fields" in token else "rlp_encoded_fields_length"
                assert token == methods[field+"_"+kind]["symbol"]
                assert ("TxEip7702" if auth else "TxEip4844") in token
                suffix = "_length" if field.endswith("length") else "_fields"
                basis = kind.lower()+suffix
                addr = local[basis][0]
                alternate = local[("blob" if auth else "auth")+suffix][0]
            elif f["kind"] == 2:
                p = f["offset"]
                if p == 0x249:
                    assert token.startswith(".data.rel.ro.")
                    addr, basis, alternate = table, "BufMut", alt_table
                elif "9put_slice" in token or "6put_i8" in token:
                    assert "BufMut" in token
                    k = 56 if "9put_slice" in token else 72
                    addr, basis, alternate = t.rel[table+k], "BufMut method", t.rel[alt_table+k]
                else:
                    assert token.startswith(("anon.", ".data.rel.ro."))
                    key = p+3 if not auth and p > 0x500 else p
                    choices = loc[key]
                    basis = "source location"
                    if key == 0x391:
                        addr, = choices
                    else:
                        addr = min(pos for pos in choices if pos >= table+376)
                        alternate = min(pos for pos in choices if pos >= alt_table+376)
            else:
                basis, = [k for k in known if token.endswith(k)]
                addr = known[basis]
            if f["kind"] == 9:
                f["got_value"] = addr
                addr, = slots[addr]
                if alternate is not None:
                    f["other_value"] = alternate
                    alternate, = slots[alternate]
            if alternate is not None:
                assert alternate != addr
                f["other_address"] = alternate
            f.update(address=addr, basis=basis)
            row["fields"].append(f)
        plan.append(row)
        sources.append(code)
    plan, sources = zip(*sorted(zip(plan, sources), key=lambda row: row[0]["start"]))
    return list(plan), list(sources), notes


def verify(version, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), infer.TARGET)
    plan, sources, notes = resolve(t, version)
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
    assert (len(plan), total, sum(kinds.values())) == (5, 6939, 180)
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
    parser.add_argument("--bytes-version", choices=("1.11.1", "1.12.1"), default="1.11.1")
    parser.add_argument("output", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.bytes_version, args.output).items():
        if name == "links.json" and args.bytes_version == "1.12.1":
            name = "alternate-links.json"
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(vt.digest(data), name)
