"""RE-002. Link the remaining typed and fixed-tag Alloy transaction hashing methods."""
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
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-imports/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "7ad369ddea648770fc4f9120360bcde7f4d8d085770f9f7127ca0cbebec360ec"
spec = importlib.util.spec_from_file_location("imports_probe", CHECK)
imports_probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(imports_probe)
helpers, update, vt, infer, link = imports_probe.helpers, imports_probe.update, imports_probe.vt, imports_probe.infer, imports_probe.link
def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "30e62b538210724f8897ee58de6ddf34396fe0bf7c54b5c05e6d6b74e5a195e8"))
    for items in rows.values():
        for item in items:
            u = item["start"]
            assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
    return {name:[r["start"] for r in items] for name, items in rows.items()}


FIXED = WORK / "RE-002-node115-tokio-alloy-fixed"
SHORT = WORK / "RE-002-node115-tokio-alloy-hash"
TYPED = WORK / "RE-002-node115-alloy-typed-tx-hash"
BUF = WORK / "RE-002-node115-tokio-alloy-trie-bufmut"
TAGS = {"BLOB":4844, "ACCESS":2930, "AUTHORIZED":7702, "DYNAMIC":1559}
FIXED_ORDER = ("ACCESS_ONE", "DYNAMIC_TWO", "AUTHORIZED_THREE", "DYNAMIC_FOUR",
               "ACCESS_FIVE", "DYNAMIC_FIVE", "ACCESS_SIX", "DYNAMIC_SEVEN")
SHORT_ORDER = ("BLOB", "AUTHORIZED", "DYNAMIC", "ACCESS", "SIGNED_BLOB")
CENSUS_ORDER = ("SIGNED_ACCESS", "SIGNED_AUTHORIZED", "SIGNED_DYNAMIC")


def compiler(version):
    fixed = json.loads(vt.get(FIXED/"local.json", "3952321130d2912875f3d5566c1b3f88da5a7d0eae9d91deee13df90b8a96d4d"))
    short = json.loads(vt.get(SHORT/"local.json", "7b24c1a546dbf70ab57d2ac3f9a2afdc704a703ae6bd89d0851f484ca4e1af08"))
    typed = json.loads(vt.get(TYPED/"records.json", "f7f5932b4a98c5618daa0ab21b4a29d491348069efb787ab0c696252d13e3613"))
    bodies = vt.get(FIXED/"bodies.bin", "cfc166830597e02dd1850b70bbc645968699e9d8af2658117786a38bdc95a593")
    hashes = vt.get(SHORT/"bodies.bin", "5972b13098c81917636dce7649268e833064a85c729661e6bae81972688f4e0d")
    pairs = vt.get(TYPED/"body.bin", "6d9d5ec9f5503f820dbf8e190194636088999b05c200b6f8e305b463c4c2977d")
    census = vt.get(WORK/"RE-002-node115-thinlto-wave4-census/bodies.bin",
                    "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16")
    units = {}
    for methods, order, data in ((fixed["builds"][version]["multi"]["methods"], FIXED_ORDER, bodies),
                                 (short["builds"]["0.1.8"]["multi"]["methods"], SHORT_ORDER, hashes)):
        offset = 0
        for k in order:
            m = methods[k]
            code = data[offset:][:m["length"]]
            assert vt.digest(code) == m["body_sha256"]
            if k in FIXED_ORDER:
                assert m["length"] == 1253 and len(m["relocations"]) == 34
                assert fixed["builds"]["1.12.2"]["multi"]["methods"][k]["length"] == 1213
            elif k != "SIGNED_BLOB":
                assert short["builds"]["0.1.9"]["multi"]["methods"][k]["length"] < len(code)
            units[k] = m, code
            offset += len(code)
        assert offset == len(data)
    for i, k in enumerate(CENSUS_ORDER):
        m = short["builds"]["0.1.8"]["multi"]["methods"][k]
        code = census[450471+503*i:][:503]
        assert vt.digest(code) == m["body_sha256"] and m["length"] == 503
        units[k] = m, code
    for r in typed["records"]:
        name, = [key for key, eip in TAGS.items() if r["feature"] == "t"+str(eip)]
        size = 1254 if r["codegen_units"] == 2 else 1253
        code = pairs[r["source_offset"]:][:size]
        assert vt.digest(code) == r["source_body_sha256"] and len(r["relocations"]) == 34
        if size == 1253:
            k = "AUTHORIZED_THREE" if name == "AUTHORIZED" else "DYNAMIC_FOUR"
            m, other = units[k]
            assert code == other and vt.bare(m["relocations"]) == vt.bare(r["relocations"])
        else:
            # This compiler packet preserves canonical field labels.
            units[name+"_TWO_CGU"] = dict(symbol=r["feature"], relocations=r["relocations"]), code
    assert len(units) == 18
    return units


def select(t, units):
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    sites = {}
    for k, (_, c) in units.items():
        same = [key for key, (_, other) in units.items() if other == c]
        assert len(hits[k]) == len(same), (k, same, list(map(hex,hits[k])))
        sites[k] = hits[k][same.index(k)]
    assert len(set(sites.values())) == len(units)
    return sites


def table_assignments(t, sites):
    raw = vt.get(BUF/"links.json", "6a4fd452e60a166a5e1809e25e868810f3ef0af00b473684cbbf74e2bc0e0781")
    refs = json.loads(raw)
    linked = vt.get(BUF/"linked.bin", "0d0c1d074fa330a06e4138eff07d9ca2eaa9704a2909bf65815635588249aa24")
    tables = imports_probe.bufmut(t)
    pools = refs["pools"]
    assert pools["tables"] == sorted(tables.values())
    reserve = dict(zip(pools["tables"], pools["reserves"], strict=True))
    for row in refs["functions"]:
        u = row["start"]
        assert t.body(u) == linked[row["offset"]:][:row["size"]]
    assignments = {}
    for k, u in sites.items():
        p = tables[min(q for q in tables if q > u)]
        assert t.rel[p+56] in pools["selected"]["slice"]
        assert t.rel[p+72] in pools["selected"]["byte"]
        assignments[k] = p
    assert len(set(assignments.values())) == 9
    return assignments, reserve


def data(t, chosen):
    # Three groups have a line-42 descriptor immediately before their
    # table. All others have it after the table with the line-62 record.
    locations = imports_probe.locations(t)
    state, = locations[0x391]
    groups = {}
    for table in sorted(set(chosen.values())):
        a = min(p for p in locations[0x50a] if p >= table-24)
        b = min(p for p in locations[0x524] if p >= table+376)
        header = min(p for p in locations[0x517] if p >= table+376)
        assert (a == table-24 and b == table+376) or (a >= table+376 and b == a+24)
        assert header > b
        groups[table] = [a, header, b, a]
    return state, groups


def resolve(t, version):
    units = compiler(version)
    local = anchors(t)
    sites = select(t, units)
    tables, reserves = table_assignments(t, sites)
    state, groups = data(t, tables)
    bases, slots, imports, resume = infer.bindings(t)
    known = {k:bases[k] for k in ("handle_error", "_rjem_je_malloc", "_rjem_je_sdallocx",
                                  "KECCAK_ASM_SHA3_absorb", "KECCAK_ASM_SHA3_squeeze")}
    for key in ("panic_const_add_overflow", "panic_const_sub_overflow"):
        known[key], = update.anchors(t)[key]
    plan, sources = [], []
    for k, (m, code) in units.items():
        u = sites[k]
        tx = k.removeprefix("SIGNED_").split("_")[0]
        alt_tx = {"ACCESS":"DYNAMIC", "DYNAMIC":"AUTHORIZED", "AUTHORIZED":"BLOB", "BLOB":"ACCESS"}[tx]
        table = tables[k]
        other = next(q for q in groups if reserves[q] != reserves[table])
        role = "signed" if k.startswith("SIGNED_") else "variable" if k in SHORT_ORDER else "fixed"
        row = dict(role=f"trie_{role}{TAGS[tx]}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                   input_sha256=vt.digest(code), fields=[])
        descriptors = 0
        for original in m["relocations"]:
            f = dict(original)
            token, pos, alt = re.sub(r"#[0-9]+$", "", f["symbol"]), f["offset"], None
            if token in imports:
                assert token in ("memcpy", "memset") and f["kind"] == 9
                f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                row["fields"].append(f)
                continue
            if token == "_Unwind_Resume":
                addr, basis = resume, "PLT"
            elif "25rlp_encoded_fields_length" in token or "17rlp_encode_fields" in token:
                index = int("17rlp_encode_fields" in token)
                assert "TxEip"+str(TAGS[tx]) in token
                addr, basis = local[tx][index], ("length", "encoder")[index]
                alt = local[alt_tx][index]
            elif "24eip2718_encode_with_type" in token or "17rlp_encode_signed" in token:
                assert role == "variable" and f["kind"] == 4
                assert token.removeprefix(".text.") == units["SIGNED_"+tx][0]["symbol"]
                addr, basis = sites["SIGNED_"+tx], "type encoder"
                alt = sites["SIGNED_"+alt_tx]
            elif "do_reserve_and_handle" in token:
                assert f["kind"] == 4
                addr, basis, alt = reserves[table], "BufMut reserve", reserves[other]
            elif "ruint" in token and "6encode" in token:
                addr, basis = local["uint"][0], "uint"
            elif f["kind"] == 2:
                if pos in (564,552,396,395):
                    addr, basis, alt = table, "BufMut", other
                elif "9put_slice" in token or "6put_i8" in token:
                    idx = 56 if "9put_slice" in token else 72
                    addr, basis, alt = t.rel[table+idx], "BufMut slot", t.rel[other+idx]
                elif pos in (885,880,608,607):
                    addr, basis = state, "state.rs"
                else:
                    assert "anon." in token
                    addr, basis, alt = groups[table][descriptors], "source descriptor", groups[other][descriptors]
                    descriptors += 1
            else:
                basis, = [name for name in known if token.endswith(name)]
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
        assert descriptors == {"fixed":4, "variable":3, "signed":1}[role]
        plan.append(row)
        sources.append(code)
    plan, sources = zip(*sorted(zip(plan, sources), key=lambda row: row[0]["start"]))
    return list(plan), list(sources), dict(version=version, groups=groups, state=state, sites=sites, tables=tables)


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
    assert (len(plan), total, sum(kinds.values())) == (18, 18042, 452)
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
