"""RE-002. Link Alloy RLP decoders, legacy transaction glue and the withdrawals root."""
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
TOKENS = {
    "bytes": ("alloy_primitives..bytes_..Bytes", 563),
    "u64": ("u64$u20$as", 529),
    "u128": ("u128$u20$as", 544),
    "wide": ("ruint..Uint", 714),
    "short": ("ruint..Uint", 681),
    "authorizations": ("vec..Vec", 904),
    "slots": ("vec..Vec", 1019),
    "delegated": ("vec..Vec", 2700),
    "blob": ("vec..Vec", 1795),
    "access": ("vec..Vec", 2649),
    "txhash": ("17tx_hash_with_type", 531),
    "signing": ("18encode_for_signing", 348),
    "authorization": ("auth_list..SignedAuthorization", 2457),
    "withdrawals": ("ordered_trie_root_with_encoder", 2712),
}


def compiler(folder, old):
    paths = sorted(folder.glob("hl_i3929_alloy_bin-*.o"))
    names = ("ordered_trie_root_with_encoder", "alloy_rlp..decode..Decodable",
             "17tx_hash_with_type17h", "encode_for_signing17h", "8grow_one")
    rows = vt.objects(paths, lambda n: 1 if any(k in n for k in names) else None)
    units = {}
    for role, (token, size) in TOKENS.items():
        if role == "withdrawals" and not old:
            continue
        choices = [(m, c) for m, c in rows if token in m["symbol"] and len(c) == size]
        assert choices, role
        m, c = choices[0]
        assert all(c == other and vt.bare(m["relocations"]) == vt.bare(meta["relocations"])
                   for meta, other in choices)
        units[role] = m, c
    for role in ("slots", "blob"):
        token, = [f["symbol"] for f in units[role][0]["relocations"] if "grow_one" in f["symbol"]]
        units["grow"+role], = [(m, c) for m, c in rows if m["symbol"] == token and len(c) == 88]
    return units


def definitions(folder, units):
    required = {f["symbol"] for m, _ in units.values() for f in m["relocations"]}
    owners = {m["object"] for m, _ in units.values()}
    files, public = {}, {}
    for p in sorted(folder.glob("hl_i3929_alloy_bin-*.o")):
        raw = p.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        if p.name in owners:
            files[p.name] = elf
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name in required and not sym.name.startswith(".L") and isinstance(sym["st_shndx"], int):
                assert sym.name not in public
                public[sym.name] = elf, sym
    return {role:files[m["object"]] for role, (m, _) in units.items()}, public


def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "afd1136ce7c8308bb7a9da91ef48bd9173f21993cfd1f3fadb95629fb13c009e"))
    result = {}
    for key, items in rows.items():
        for item in items:
            u = item["start"]
            assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
        result[key] = [item["start"] for item in items]
    # The two otherwise identical grow_one instances call different
    # finish_grow implementations. One scales by 3 * 16, the other by 32.
    assert bytes.fromhex("48c1e1044c8d3449") in t.body(result["finish_list"][0])
    assert bytes.fromhex("49c1e605") in t.body(result["finish_slots"][0])
    return result


def detail(t, name, role, rank, files, definitions, locations, tables, local, notes):
    elf = files[role]
    if name in definitions:
        elf, sym = definitions[name]
        i = sym["st_shndx"]
    elif name.startswith(".L"):
        sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name == name]
        i = sym["st_shndx"]
    else:
        sym, i = None, elf.get_section_index(name)
    sec = elf.get_section(i)
    if sec.name.startswith(".rodata"):
        value = update.definition(elf, sym) if sym else sec.data()
        pc, = infer.aligned(t, value, 1)
        return pc, "constant", None
    if sec["sh_size"] == 40:
        fields = update.relocations(elf, i)
        stem, = [k for k in tables if k+"_clone" in fields[0][0].name]
        return tables[stem], stem, None
    if sec["sh_size"] == 376:
        drop, remaining = local["legacy_table"]
        pc, = [p for p, u in t.rel.items() if u == drop and t.rel.get(p+24) == remaining and
               t.read(t.dr, p, 376) == sec.data()]
        return pc, "legacy_table", None
    witness = update.location(elf, i)
    candidates = sorted(p for p, d in locations.items() if update.matches(d, witness))
    assert candidates, (role, witness)
    if len(candidates) == 1:
        return candidates[0], "location", None
    if role in ("delegated", "blob", "access"):
        assert witness == (b"alloy-eip2930/src/lib.rs", 15, 54) and len(candidates) == 4
        group = {"delegated": 0, "blob": 1, "access": 2+rank}[role]
        return candidates[group], "access_location", candidates[(group+1) % 4]
    if role in ("wide", "short"):
        assert witness[0] == b"ruint/src/bytes.rs" and witness[1] in (257, 259)
        assert witness[2] == 13 and len(candidates) == 9
        if role == "wide":
            # The first following record belongs to the same transaction.
            addr = min(p for p in candidates if p > notes["access_starts"][rank])
        else:
            # The authorization and nearby narrow decoders precede the
            # SignedAuthorization location. Select the final two pairs.
            addr = [p for p in candidates if p < notes["authorization"]][-2+rank]
        return addr, "integer_location", candidates[(candidates.index(addr)+1) % len(candidates)]
    assert role == "withdrawals" and witness == (b"alloy-trie/src/root.rs", 42, 17)
    near, = [p for p, d in locations.items() if update.matches(d, (witness[0], 44, 21))]
    addr = helpers.nearest(near, candidates)
    assert near-addr == 24
    return addr, "root_location", next(p for p in candidates if p != addr)


def resolve(t, folder):
    preferred, control = folder/"wd/objects", folder/"al/objects"
    units = compiler(preferred, True)
    alternative = compiler(control, False)
    for role, (m, c) in alternative.items():
        meta, code = units[role]
        assert code == c and vt.bare(meta["relocations"]) == vt.bare(m["relocations"]), role
    for role in ("delegated", "blob", "access", "authorization"):
        m, _ = alternative[role]
        elf = ELFFile(io.BytesIO((control/m["object"]).read_bytes()))
        sec, = [f["symbol"] for f in m["relocations"] if f["symbol"].startswith(".data.rel.ro.")]
        descriptor = update.location(elf, elf.get_section_index(sec))
        if role == "authorization":
            assert descriptor == (b"alloy-eip7702/src/auth_list.rs", 225, 24)
        else:
            assert descriptor == (b"alloy-eip2930/src/lib.rs", 19, 54)
    prior = WORK/"RE-002-i3929-p01-alloy-withdrawals-root/bodies.bin"
    assert units["withdrawals"][1] == vt.get(prior, "98aa26097210126cdf9d5f01da4bde67c5e2d27b34e87204027e2fd7c080b285")
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    files, defs = definitions(preferred, units)
    tables, _ = roots.proofs.anchors(t)
    local = anchors(t)
    for key, role in [("grow_list","growblob"), ("grow_slots","growslots")]:
        assert local[key][0] in hits[role]
        hits[role] = local[key]
    assert len(hits["short"]) == 4
    hits["short"] = [p for p in hits["short"] if hits["u64"][-1] < p < hits["authorization"][0]]
    assert len(hits["short"]) == 2
    locations = update.descriptors(t)
    for bad in [(b"alloy-eip2930/src/lib.rs", 19, 54), (b"alloy-eip7702/src/auth_list.rs", 225, 24)]:
        assert not any(update.matches(d, bad) for d in locations.values())
    access = sorted(p for p, d in locations.items() if update.matches(d, (b"alloy-eip2930/src/lib.rs", 15, 54)))
    auth, = [p for p, d in locations.items() if update.matches(d, (b"alloy-eip7702/src/auth_list.rs", 212, 24))]
    notes = dict(access_starts=access, authorization=auth)
    assert len(access) == 4 and len(hits["wide"]) == 3
    bases, slots, imports, resume = infer.bindings(t)
    known = {k: bases[k] for k in ("KECCAK_ASM_SHA3_absorb", "KECCAK_ASM_SHA3_squeeze", "handle_error", "panic_in_cleanup")}
    for token in ("_rjem_malloc", "_rjem_sdallocx"):
        known[token] = bases[token.replace("_rjem_", "_rjem_je_")]
    for token in ("do_reserve_and_handle", "panicking5panic", "hash_builder..HashBuilder", "4root17h", "8add_leaf"):
        known[token], = local[token]
    for token in ("panic_const_add_overflow", "panic_const_sub_overflow", "panic_bounds_check"):
        known[token], = update.anchors(t)[token]
    for token, name in [("length_with_signature", "legacy_len"), ("17rlp_encode_fields", "legacy_fields"),
                        ("17rlp_encode_signed", "legacy_signed"), ("25rlp_encoded_fields_length", "legacy_length")]:
        known[token], = local[name]
    plan, sources = [], []
    for role, (m, code) in units.items():
        for rank, u in enumerate(hits[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token, alternate = f["symbol"], None
                if token in imports:
                    assert f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                if token == "_Unwind_Resume":
                    addr, basis = resume, "PLT"
                elif "grow_one" in token:
                    if role == "authorizations":
                        addr, basis = local["grow_account"][0], "grow_account"
                    else:
                        basis, = [k for k in ("growblob", "growslots") if token == units[k][0]["symbol"]]
                        addr, = hits[basis]
                        alternate, = hits["growblob" if basis == "growslots" else "growslots"]
                elif "finish_grow" in token:
                    basis = "finish_list" if role == "growblob" else "finish_slots"
                    addr, = local[basis]
                    alternate, = local["finish_list" if basis == "finish_slots" else "finish_slots"]
                elif "drop_in_place" in token and "AccessList" in token:
                    options = local["drop_list"]
                    addr, basis = helpers.nearest(u, options), "drop_list"
                    alternate = options[(options.index(addr)+1) % len(options)]
                elif "SignedAuthorization" in token:
                    addr, basis = hits["authorization"][0], "authorization"
                elif "alloy_rlp..decode..Decodable" in token:
                    basis = "slots" if "vec..Vec" in token else "short"
                    addr = helpers.nearest(u, hits[basis])
                elif token.startswith(("anon.", ".L", ".data.", ".rodata.")) or "PROMOTABLE" in token:
                    addr, basis, alternate = detail(t, token, role, rank, files, defs, locations, tables, local, notes)
                else:
                    keys = [k for k in known if k in token]
                    assert len(keys) == 1, (role, token, keys)
                    basis, = keys
                    addr = known[basis]
                if f["kind"] == 9:
                    f["got_value"] = addr
                    addr, = slots[addr]
                    if alternate is not None:
                        f["other_value"] = alternate
                        alternate, = slots[alternate]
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
    assert (len(plan), total, sum(kinds.values())) == (29, 27973, 218)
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
