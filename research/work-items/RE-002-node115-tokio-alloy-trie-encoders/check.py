"""RE-002. Place the block-root probe's transaction encoders and adjacent helpers."""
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
TYPES = ("7702", "4844", "1559", "2930")
METHODS = {
    "log": ("13log_key_value17h", 609),
    "legacy": ("17rlp_encode_signed17h", 720),
    "length": ("25rlp_encoded_fields_length17h", 353),
    "fields": ("SignedAuthorization10fields_len17h", 441),
    "auth": ("auth_list..SignedAuthorization", 391),
    "keccak": ("14keccak256_impl17h", 338),
    "event": ("log..Log$u20$as", 656),
    "mask": ("TrieMask$u20$as", 51),
    "index": ("19panic_invalid_index", 76),
    "slice": ("19panic_invalid_slice", 86),
}
for kind, size, length in zip(TYPES, (2212, 2334, 2036, 1860), (931, 989, 784, 704)):
    METHODS["encode"+kind] = ("TxEip"+kind, size)
    METHODS["length"+kind] = ("TxEip"+kind, length)


def compiler(folder):
    paths = [p for p in sorted(folder.glob("hl_tr_probe*.o")) if p.read_bytes()[:4] == b"\x7fELF"]
    files = {p.name:ELFFile(io.BytesIO(p.read_bytes())) for p in paths}
    rows = vt.objects(paths, lambda n: 1 if any(k in n for k, _ in METHODS.values()) else None)
    units = {}
    for role, (token, size) in METHODS.items():
        units[role], = [(m, c) for m, c in rows if token in m["symbol"] and len(c) == size]
    display, = [r["symbol"].removeprefix(".text.") for r in units["log"][0]["relocations"]
                if "Display$GT$3fmt" in r["symbol"]]
    units["display"], = vt.objects(paths, lambda n: 1 if n == display else None)
    for role, (m, _) in units.items():
        if role[-4:] in TYPES:
            expected = "17rlp_encode_fields" if role.startswith("encode") else "25rlp_encoded_fields_length"
            assert expected in m["symbol"]
            assert m["object"] == units["length"+role[-4:]][0]["object"]
    required = {f["symbol"] for m, _ in units.values() for f in m["relocations"]}
    public = {}
    for elf in files.values():
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name in required and isinstance(sym["st_shndx"], int) and not sym.name.startswith(".L"):
                assert sym.name not in public
                public[sym.name] = elf, sym
    defs = {}
    for role, (m, _) in units.items():
        elf = files[m["object"]]
        local = {s.name:(elf, s) for s in elf.get_section_by_name(".symtab").iter_symbols()
                 if s.name in required and s.name.startswith(".L")}
        defs[role] = public | local
    old = WORK/"RE-002-i3929-p01-alloy-consensus-rlp/bodies.bin"
    first = vt.get(old, "3917072796463c034e94b9d6333f5532cc6da58d4c57915ad2d7dd4a9e02fa7c")
    assert b"".join(units["encode"+k][1] for k in TYPES[:3]) == first
    last = WORK/"RE-002-node115-tokio-alloy-2930/bodies.bin"
    assert units["encode2930"][1] == vt.get(last, "733b591a36a99c1e2c34c26f3b07a4d5d9632729d263fa0254f0667ca0409200")
    return units, {role:files[m["object"]] for role, (m, _) in units.items()}, defs


def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "e0358ab15e7dca5cb68ae6326a1259edd73456ad9ac88bed703526ea4b2c0e75"))
    known = {}
    for k, entry in rows.items():
        p = entry["start"]
        assert t.frames[p] == entry["end"] and vt.digest(t.body(p)) == entry["target_body_sha256"]
        assert k.split("_")[0] in entry["label"]
        known[k] = p
    return known


def log_data(t, elf, locations):
    # The four-unit object contains four of the same local tables as
    # the three non-inlined builds. Use the panic record as the origin.
    data, _ = roots.pool(t, elf, locations)
    by_id = {roots.index(sec):(i, sec) for i, sec in enumerate(elf.iter_sections()) if sec.name in data}
    i, pivot = by_id[14]
    panic = update.location(elf, i)
    origins = sorted(p for p, d in locations.items() if update.matches(d, panic) and p != data[pivot.name])
    original = data[pivot.name]
    assert len(origins) == 3
    result = {}
    for n in (9, 14, 16, 17):
        _, sec = by_id[n]
        offsets = [p + data[sec.name] - original for p in origins]
        for addr in offsets:
            if n != 14:
                assert t.read(t.dr, addr, 32) == sec.data()
                assert addr+24 in t.rel
        result[sec.name] = offsets
    _, first = by_id[5]
    _, second = by_id[8]
    literals = sorted(p for p in infer.aligned(t, first.data()+second.data(), 1) if p != data[first.name])
    assert len(literals) == 3, literals
    result[first.name] = literals
    return result


def detail(t, name, role, files, defs, locations, earlier):
    if name in defs[role]:
        elf, sym = defs[role][name]
        i = sym["st_shndx"]
    else:
        elf, sym = files[role], None
        i = elf.get_section_index(name)
    sec = elf.get_section(i)
    if sec.name.startswith(".rodata"):
        raw = update.definition(elf, sym) if sym else sec.data()
        matches = sorted(infer.aligned(t, raw, 1))
        if raw == b"\xc0\x00":
            assert sec.name == ".rodata.str1.1"
            matches = [p for p in matches if p > t.ro["sh_addr"] and t.read(t.ro, p-1, 1) == b"\x00"]
            return matches[0], "format", matches[1]
        if len(matches) != 1:
            assert raw.startswith(b"internal error: entered") and role == "slice"
            masks, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                      if "SLICE_MASKS" in s.name and s["st_size"] == 2080]
            addr, = infer.aligned(t, update.definition(elf, masks), 1)
            return helpers.nearest(addr, matches), "nybbles", matches[0]
        return matches[0], "constant", None
    assert sec.name.startswith(".data.rel.ro.") and sec["sh_size"] == 24
    witness = update.location(elf, i)
    candidates = sorted(p for p, d in locations.items() if update.matches(d, witness))
    if witness == (b"alloy-eip2930/src/lib.rs", 19, 68):
        assert not candidates
        # The other locked compiler graph supplies this source location.
        candidates = sorted(p for p, d in locations.items() if update.matches(d, earlier))
        assert len(candidates) == 4
    if len(candidates) == 1:
        return candidates[0], "location", None
    assert role[-4:] in TYPES, (role, witness, candidates)
    own = []
    for j, record in enumerate(elf.iter_sections()):
        if not record.name.startswith(".data.rel.ro.") or record["sh_size"] != 24:
            continue
        loc = update.location(elf, j)
        if loc[0].endswith(b"/transaction/eip"+role[-4:].encode()+b".rs"):
            own.extend(p for p, d in locations.items() if update.matches(d, loc))
    assert own
    assert any(p >= min(own) for p in candidates), (role, witness, own, candidates)
    addr = min(p for p in candidates if p >= min(own))
    return addr, "transaction", next(p for p in candidates if p != addr)


def resolve(t, folder):
    units, files, defs = compiler(folder)
    prior = WORK/"RE-002-node115-tokio-alloy-2930/local.json"
    runs = json.loads(vt.get(prior, "dce549c84da9d25af50af7464a76b2ed919ea72c96c5cd15076d9a5031ec55ff"))["builds"]
    old, recent = runs["primary"], runs["moved"]
    assert old["positions"][0] == ["alloy-eip2930-0.2.3/src/lib.rs", 15, 68]
    assert recent["positions"][0] == ["alloy-eip2930-0.2.4/src/lib.rs", 19, 68]
    for kind, tag in zip(TYPES, ("AUTHORIZED", "BLOB", "DYNAMIC", "ACCESS"), strict=True):
        for role, method in (("encode", "rlp_encode_fields"), ("length", "rlp_encoded_fields_length")):
            name = tag+"."+method
            for run in (old, recent):
                item = run["methods"][name]
                m, c = units[role+kind]
                assert vt.digest(c) == item["body_sha256"]
                assert vt.bare(m["relocations"]) == vt.bare(item["relocations"])
    earlier = (b"alloy-eip2930/src/lib.rs", *old["positions"][0][1:])
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    known = anchors(t)
    known.update({k:v[0] for k, v in update.anchors(t).items() if k in (
        "DefaultCallsite8register", "Display3fmt", "__is_enabled", "expect_failed", "panic_const_add_overflow",
        "panic_const_sub_overflow", "panic_fmt")})
    base, slots, imports, _ = infer.bindings(t)
    for k in ("KECCAK_ASM_SHA3_absorb", "KECCAK_ASM_SHA3_squeeze"):
        known[k] = base[k]
    calls, = update.traces(t, defs["log"], slots).values()
    level = 0x64fee60
    previous = WORK / "RE-002-i3929-elf-http-stack-locations/check.py"
    witness = vt.get(previous, "c98b43f90c9e23078caa10a9ed6f1af1c7698623c48a70a56d3e4ac0ae2c9667")
    assert b'(0x64fee60,8,"metadata9MAX_LEVEL")' in witness
    known["metadata9MAX_LEVEL"], known["__CALLSITE"] = level, calls
    ext = update.anchors(t)
    known["get_default"], = [p for p in ext["get_default"] if t.frames[p]-p == 448]
    locations = update.descriptors(t)
    data = log_data(t, files["log"], locations)
    assert len(hits["log"]) == 4
    excluded = helpers.nearest(roots.anchors(t)["add_leaf"], hits["log"])
    hits["log"].remove(excluded)
    hits["mask"] = [helpers.nearest(roots.anchors(t)["track_branch"], hits["mask"])]
    for key, role in [("SignedAuthorization10fields_len", "fields"), ("auth_list..SignedAuthorization","auth"),
                      ("25rlp_encoded_fields_length", "length")]:
        known[key], = hits[role]
    known["17rlp_encode_fields"] = known.pop("TxLegacy")
    known["ruint"] = known.pop("ruint_primitive")
    notes = dict(logging_data=data, excluded=excluded, access_record=old["positions"][0],
                 unmatched_record=recent["positions"][0])
    plan, sources = [], []
    for role, (m, code) in units.items():
        if role == "display":
            continue
        assert len(hits[role]) == (3 if role == "log" else 1), (role, hits[role])
        for rank, u in enumerate(hits[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token, alternate = f["symbol"], None
                if token in data:
                    options = data[token]
                    addr, basis, alternate = options[rank], "log_group", options[(rank+1)%3]
                elif "Display$GT$3fmt" in token:
                    addr = helpers.nearest(ext["keccak256"][rank], hits["display"])
                    alternate = helpers.nearest(ext["keccak256"][(rank+1)%3], hits["display"])
                    basis = "display"
                elif token in imports:
                    assert f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                elif "ruint" in token:
                    assert role in ("auth","legacy")
                    basis = "ruint_auth" if role == "auth" else "ruint"
                    addr = known[basis]
                    alternate = known["ruint" if role == "auth" else "ruint_auth"]
                elif token.startswith(("anon.", ".L", ".data.", ".rodata.")):
                    addr, basis, alternate = detail(t, token, role, files, defs, locations, earlier)
                else:
                    matches = [k for k in known if k in token]
                    assert len(matches) == 1, (role, token, matches)
                    basis, = matches
                    addr = known[basis]
                if f["kind"] == 9:
                    f["got_value"] = addr
                    if len(slots[addr]) == 2:
                        assert basis == "Display3fmt"
                        addr, alternate = sorted(slots[addr])
                    else:
                        addr, = slots[addr]
                if alternate is not None:
                    assert addr != alternate
                    f["other_address"] = alternate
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
    assert (len(plan), total, sum(kinds.values())) == (20, 16789, 132)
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
