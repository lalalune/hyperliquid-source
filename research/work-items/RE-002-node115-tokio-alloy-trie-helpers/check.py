"""RE-002. Link matching copies of the Alloy trie cleanup and wrapper sections."""
import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Use Python without -O")

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
LINK = WORK / "RE-002-node115-tokio-alloy-trie-link"
assert sha256((LINK / "project.py").read_bytes()).hexdigest() == "0589d1117abd855ea78031a39b3d860c054709b50aca5856a99ec67e34839cae"
assert sha256((LINK / "infer.py").read_bytes()).hexdigest() == "155fafca5c8c19fda25e2380698031f3522b5503497bfd0157dae4633f9bf0bf"
sys.path.insert(0, str(LINK))
import infer
from infer import TARGET, vt
from project import link

TOKENS = {
    "arc": (infer.ROLES["arc_drop"], 61),
    "builder": (infer.ROLES["builder_drop"], 501),
    "tracking": (infer.ROLES["tracking_drop"], 48),
    "proof": (infer.ROLES["proof_drop"], 513),
    "keys": ("104drop_in_place$LT$core..option..Option$LT$alloy_trie..proof", 126),
    "guard": ("FnOnce9call_once17h", 21),
    "wrapper": ("16alloy_primitives5utils9keccak25617h", 339),
}


def alternate():
    packet = WORK / "RE-002-i11389-revm-rand"
    doc = json.loads(vt.get(packet / "records.json", "47ffa577e37b1fc66d529e58c4e8eee5c60795b7027ed1573c0d2f8f761155bf"))
    data = vt.get(packet / "bodies.bin", "032348b6eca9a6a5ce0189bf390458dac17b5de8ec6a9782099326cd63b33593")
    meta = doc["models"][7]
    assert TOKENS["proof"][0] in meta["symbol"] and meta["length"] == 497
    code = data[meta["offset"]:meta["offset"]+meta["length"]]
    assert vt.digest(code) == meta["body_sha256"]
    for field in meta["relocations"]:
        field["kind"] = field.pop("type")
    return meta, code


def units(folder):
    rows = vt.objects(sorted(folder.glob("*.o")), lambda x: 1 if x.startswith("_") else None)
    result = {}
    for key, (token, size) in TOKENS.items():
        unit, = [(m, code) for m, code in rows if token in m["symbol"] and len(code) == size]
        result[key] = unit
    result["alternate"] = alternate()
    return result


def scan(t, probes, fill):
    sites = {}
    for role, (meta, code) in probes.items():
        masked = bytearray(code)
        ranges = []
        for f in meta["relocations"]:
            p = f["offset"]
            assert f["width"] == 4 and code[p:p+4] == bytes(4)
            ranges.append(slice(p, p+4))
            masked[p:p+4] = bytes([fill])*4
        hits = []
        for u, end in t.frames.items():
            if end-u != len(code) or not t.text["sh_addr"] <= u < end <= t.text["sh_addr"]+t.text["sh_size"]:
                continue
            candidate = bytearray(t.body(u))
            for r in ranges:
                candidate[r] = bytes([fill])*4
            if candidate == masked:
                hits.append(u)
        sites[role] = sorted(hits)
    return sites


def nearest(address, options):
    order = sorted((abs(x-address), x) for x in options)
    assert len(order) == 1 or order[0][0] < order[1][0]
    return order[0][1]


def clusters(t, hits):
    assert len(hits["guard"]) == len(hits["arc"]) == 2
    assert len(hits["wrapper"]) == len(hits["builder"]) == len(hits["keys"]) == 4
    assert len(hits["tracking"]) == 119
    # Select tracking drops by the four independent retained-proof sites first.
    rows = []
    for proof in sorted(hits["proof"] + hits["alternate"]):
        owner = nearest(proof, hits["builder"])
        assert nearest(owner, hits["proof"]+hits["alternate"]) == proof
        tracking = nearest(proof, hits["tracking"])
        keys = nearest(proof, hits["keys"])
        if proof in hits["proof"]:
            assert (t.frames[owner]+15) & -16 == tracking
            assert (t.frames[tracking]+15) & -16 == proof
        rows.append(dict(builder=owner, proof=proof, tracking=tracking, keys=keys))
    for key in rows[0]:
        assert len({row[key] for row in rows}) == 4
    return rows


def resolve(t, folder, probes, hits, rows):
    known, slots, imports, resume = infer.bindings(t)
    # The 497-byte object spells its jemalloc call without the ABI probe prefix.
    known["_rjem_sdallocx"] = known["_rjem_je_sdallocx"]
    files = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob("*.o"))]
    names = [f["symbol"] for f in probes["wrapper"][0]["relocations"] if f["kind"] == 2]
    token, = names
    (elf, sym), = [(e, x) for e in files
                   for x in (e.get_section_by_name(".symtab").get_symbol_by_name(token) or [])
                   if isinstance(x["st_shndx"], int)]
    raw = elf.get_section(sym["st_shndx"]).data()
    location, basis = infer.descriptor(t, elf, sym, raw[sym["st_value"]:sym["st_value"]+sym["st_size"]])
    locations = {role: list(sites) for role, sites in hits.items()}
    locations["tracking"] = [r["tracking"] for r in rows]
    # The second cluster and Arc body are in the earlier genesis link. The first
    # two keys drops have exact registrations. Keep them only as evidence here.
    for key in ("builder", "tracking", "proof"):
        locations[key].remove(rows[1][key])
    locations["keys"] = locations["keys"][2:]
    locations["arc"] = locations["arc"][:1]
    plan, sources = [], []
    for u, role in sorted((u, role) for role, sites in locations.items() for u in sites):
        m, code = probes[role]
        row = dict(role=f"{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                   input_sha256=vt.digest(code), fields=[])
        for original in m["relocations"]:
            f = dict(original)
            x = f["symbol"].removeprefix(".text.")
            if x in imports:
                assert f["kind"] == 9
                f.update(basis="GLOB_DAT", address=imports[x], got_value=0)
                row["fields"].append(f)
                continue
            if x == token:
                addr, f["basis"] = location, basis
            elif x == "_Unwind_Resume":
                addr, f["basis"] = resume, "PLT"
            elif TOKENS["arc"][0] in x:
                addr, f["basis"] = nearest(u, hits["arc"]), "arc"
            elif any(TOKENS[k][0] in x for k in ("proof", "keys", "tracking")):
                key, = [k for k in ("proof", "keys", "tracking") if TOKENS[k][0] in x]
                group, = [g for g in rows if u in (g["builder"], g["proof"])]
                addr, f["basis"] = group[key], key
            else:
                name, = [k for k in known if k in x]
                addr, f["basis"] = known[name], name
            if f["kind"] == 9:
                f["got_value"] = addr
                addr, = slots[addr]
            f["address"] = addr
            row["fields"].append(f)
        plan.append(row)
        sources.append(code)
    return plan, sources


def verify(folder, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), TARGET)
    probes = units(folder / "release")
    other = units(folder / "spare")
    for key, (m, code) in probes.items():
        n, check = other[key]
        assert code == check and vt.bare(m["relocations"]) == vt.bare(n["relocations"])
    hits = scan(t, probes, 0)
    assert hits == scan(t, probes, 255)
    rows = clusters(t, hits)
    plan, sources = resolve(t, folder / "release", probes, hits, rows)
    out.mkdir(parents=True, exist_ok=False)
    linked, shifted = link(out / "normal", plan, sources)
    swapped = deepcopy(plan)
    wrong = 0
    _, slots, _, _ = infer.bindings(t)
    for row in swapped:
        for f in row["fields"]:
            if f["basis"] == "arc":
                alt, = set(hits["arc"]) - {f["got_value"]}
                f["got_value"] = alt
                f["address"], = slots[alt]
                wrong += 1
    assert wrong == 5
    negative, _ = link(out / "swap", swapped, sources)
    total = raw = 0
    kinds = Counter()
    for row, source, code, bad, other in zip(plan, sources, linked, shifted, negative, strict=True):
        u = row["start"]
        native = t.body(u)
        before = vt.compare(source, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and not after["relocation_bytes"]
        assert all(t.read(t.text, u+shift, len(code)) != code for shift in (-1, 1))
        for i in range(len(code)):
            altered = bytearray(code)
            altered[i] ^= 1
            assert altered != native
        for f in row["fields"]:
            p = f["offset"]
            assert bad[p:p+4] != native[p:p+4]
            assert (other[p:p+4] != native[p:p+4]) == (f["basis"] == "arc")
            kinds[f["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   shifted=vt.compare(bad, native, []), swapped=vt.compare(other, native, []))
        raw += before["raw_equal_bytes"]
        total += len(code)
        print(row["role"], before["raw_equal_bytes"], "->", len(code), "exact", len(row["fields"]), "fields")
    assert (len(plan), raw, total, sum(kinds.values())) == (18, 4494, 4881, 108)
    print("Original", raw, "linked", total, "/", total, "no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected", total, "byte flips,", len(plan)*2, "shifted starts,", sum(kinds.values()),
          "shifted fields,", wrong, "swapped Arc references")
    report = dict(target_sha256=TARGET, candidates=hits, clusters=rows, functions=plan, swapped_arcs=wrong,
                  byte_flips=total, shifted_starts=len(plan)*2, shifted_fields=sum(kinds.values()))
    return {"input.bin": b"".join(sources), "linked.bin": b"".join(linked),
            "links.json": json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"}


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
