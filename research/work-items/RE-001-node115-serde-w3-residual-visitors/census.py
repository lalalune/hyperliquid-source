"""RE-001: admit node #115 residual FDE extents that the Wave 3 serde harness rebuilds.

The FDE residual ledger (RE-001-node115-fde-residual-ledger) lists .text FDE extents
that no registered byte window covers. This packet rebuilds the Wave 3 first-party
serde harness (same Cargo.lock, rustc 1.95.0, -C save-temps) and admits a residual
extent only when all of these hold:

* a rebuilt harness visitor function has the same length and is relocation-qualified
  under tools/byte_progress.compare (bytes differ only inside relocation fields);
* every candidate symbol for the extent names harness families whose metadata names
  exactly one first-party component;
* the extent overlaps no window already registered in research/byte-windows.json;
* every symbol relocation is a PLT32 call that resolves in #115 to the start of a
  registered byte window (the callee is already compared);
* every .rodata section relocation addresses a jump table that #115 reproduces entry
  by entry at the resolved table address; any other relocation rejects the extent.

--write DEPS regenerates records.json and bodies.bin from a harness build directory.
The default mode re-checks the committed records against the ELF and the registry.
The node binary is read as data, never executed.
"""
import argparse, bisect, csv, hashlib, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
W3 = ROOT / "research/work-items/RE-001-node115-first-party-serde-wave3-census"
LEDGER = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv"
PREFIX = "node115-fp-serde3r-"
FAM_RE = re.compile(r"hl_node115_serde_w3_census\.\.((?:TagEnum|WrapEnum|Enum|WrapStruct|FlatStruct|Struct)Fam)(\d+)")
R_PC32, R_PLT32 = 2, 4


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != SHA256:
        raise SystemExit("target digest mismatch")
    return data, dict((s["name"], s) for s in sections(data))


def read_va(data, secs, va, n):
    for s in secs.values():
        if s["type"] != 8 and s["address"] <= va and va + n <= s["address"] + s["size"]:
            off = s["offset"] + va - s["address"]
            return data[off:off + n]
    raise ValueError(hex(va))


def registry():
    reg = load_registry(ROOT)
    rows = [w for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    return dict((w["start"], w["id"]) for w in rows), sorted((w["start"], w["end"]) for w in rows)


def kind_of(fam):
    return "enum" if "Enum" in fam[0] else "struct"


def check(rec, body, data, secs, starts):
    n = rec["end"] - rec["start"]
    tgt = read_va(data, secs, rec["start"], n)
    if sha(tgt) != rec["target_body_sha256"] or sha(body) != rec["source_body_sha256"]:
        return "digest"
    rows = [dict(offset=r["offset"], kind=r["kind"], width=4, addend=r["addend"]) for r in rec["relocations"]]
    cmp = compare(body, tgt, rows)
    if not cmp.get("relocation_qualified") or cmp.get("relaxations"):
        return "compare"
    for r in rec["relocations"]:
        disp = struct.unpack_from("<i", tgt, r["offset"])[0]
        tva = rec["start"] + r["offset"] + disp - r["addend"]
        if r["role"] == "call":
            if r["kind"] != R_PLT32 or tva != r["target_va"] or starts.get(tva) != r["registered_window"]:
                return "call"
        elif r["role"] == "jump_table":
            if r["kind"] != R_PC32 or tva != r["target_va"]:
                return "table-address"
            got = read_va(data, secs, tva, 4 * len(r["entries"]))
            for i, a in enumerate(r["entries"]):
                want = (rec["start"] + a - tva) & 0xffffffff
                if struct.unpack_from("<I", got, 4 * i)[0] != want:
                    return "table-entry %d" % i
        else:
            return "role"
    return None


def harness_functions(deps):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    for p in sorted(Path(deps).glob("hl_node115_serde_w3_census-*.rcgu.o")):
        if p.name.endswith(".rcgu.o.rcgu.o"):
            continue
        f = ELFFile(open(p, "rb"))
        st = f.get_section_by_name(".symtab")
        relsec = dict((rs["sh_info"], rs) for rs in f.iter_sections() if isinstance(rs, RelocationSection))
        xs = [s for s in f.iter_sections() if s["sh_type"] == "SHT_SYMTAB_SHNDX"]

        def shndx(i, s):
            v = s["st_shndx"]
            if v in ("SHN_XINDEX", 0xffff) and xs:
                return xs[0].get_section_index(i)
            return v if isinstance(v, int) else None

        for si, sym in enumerate(st.iter_symbols()):
            if sym["st_info"]["type"] != "STT_FUNC" or shndx(si, sym) is None:
                continue
            fsec = shndx(si, sym)
            m = FAM_RE.search(sym.name)
            if not m or "visit_" not in sym.name:
                continue
            sec = f.get_section(fsec)
            if sym["st_value"] != 0 or sym["st_size"] != sec["sh_size"]:
                continue
            rels = []
            for r in (relsec[fsec].iter_relocations() if fsec in relsec else []):
                s2 = st.get_symbol(r["r_info_sym"])
                table, name2 = None, s2.name
                if s2["st_info"]["type"] == "STT_SECTION":
                    rsec = f.get_section(shndx(r["r_info_sym"], s2))
                    name2 = "section " + rsec.name
                    jr = relsec.get(shndx(r["r_info_sym"], s2))
                    ents = sorted(jr.iter_relocations(), key=lambda e: e["r_offset"]) if jr else []
                    ok = (rsec.name.startswith(".rodata") and ents and rsec["sh_size"] == 4 * len(ents)
                          and [e["r_offset"] for e in ents] == [4 * j for j in range(len(ents))]
                          and all(e["r_info_type"] == R_PC32 and shndx(e["r_info_sym"], st.get_symbol(e["r_info_sym"])) == fsec for e in ents))
                    if rsec.name.startswith(".rodata"):
                        table = (rsec.name, [e["r_addend"] - 4 * j for j, e in enumerate(ents)] if ok else None)
                rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], name2, table))
            yield p.name, sym.name, (m.group(1), int(m.group(2))), sec.data(), rels


def candidates(deps, data, text):
    residual = dict()
    for row in csv.DictReader(open(LEDGER), delimiter="\t"):
        s, e = int(row["start_va"], 16), int(row["end_va"], 16)
        residual.setdefault(e - s, []).append(s)
    cands = dict()
    for pname, sname, fam, body, rels in harness_functions(deps):
        n = len(body)
        if n not in residual:
            continue
        rows = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _, _ in rels]
        for va in residual[n]:
            off = text["offset"] + va - text["address"]
            tgt = data[off:off + n]
            cmp = compare(body, tgt, rows)
            if cmp.get("relocation_qualified") and not cmp.get("relaxations"):
                cands.setdefault(va, []).append((pname, sname, fam, body, rels, tgt))
    return cands


def resolve(va, rels, tgt, starts):
    out = []
    for o, k, a, symname, table in rels:
        disp = struct.unpack_from("<i", tgt, o)[0]
        tva = va + o + disp - a
        if table is not None:
            if k != R_PC32 or table[1] is None:
                return None, "unverifiable section relocation %s" % table[0][:50]
            out.append(dict(offset=o, kind=k, addend=a, role="jump_table", target_va=tva,
                            section=table[0], entries=table[1]))
        elif k != R_PLT32 or tva not in starts:
            return None, "relocation %s -> 0x%x is not a registered window start" % (symname[:70], tva)
        else:
            out.append(dict(offset=o, kind=k, addend=a, role="call", symbol=symname,
                            target_va=tva, registered_window=starts[tva]))
    return out, None


def generate(deps):
    data, secs = load_target()
    starts, taken = registry()
    tstarts = [a for a, _ in taken]
    fm = json.loads((W3 / "family_meta.json").read_text(encoding="utf-8"))
    meta = dict((("enum", r["idx"]), r) for r in fm["enums"])
    meta.update((("struct", r["idx"]), r) for r in fm["structs"])
    cands = candidates(deps, data, secs[".text"])
    records, rejected, blob = [], dict(), bytearray()
    for va in sorted(cands):
        hits = sorted(cands[va], key=lambda h: h[1])
        n = len(hits[0][3])
        comps = set(meta.get((kind_of(h[2]), h[2][1]), dict()).get("component") for h in hits)
        i = bisect.bisect_right(tstarts, va + n - 1) - 1
        if i >= 0 and taken[i][1] > va:
            rejected["0x%x" % va] = "overlaps a registered window"
            continue
        if len(comps) != 1 or None in comps:
            rejected["0x%x" % va] = "family components %s" % sorted(map(str, comps))
            continue
        pname, sname, fam, body, rels, tgt = hits[0]
        out, bad = resolve(va, rels, tgt, starts)
        if bad:
            rejected["0x%x" % va] = bad
            continue
        row = meta[(kind_of(fam), fam[1])]
        names = row.get("variants") or row.get("fields") or []
        rec = dict(id="%s%s-%x" % (PREFIX, row["component"], va), component=row["component"],
                   family="%s%d" % fam, family_size=len(names), family_preview=names[:3],
                   candidates=sorted(set(h[1] for h in hits)), symbol=sname, cgu=pname,
                   start=va, end=va + n, bytes=n, raw_equal=body == tgt,
                   target_body_sha256=sha(tgt), source_offset=len(blob),
                   source_body_sha256=sha(body), relocations=out)
        err = check(rec, body, data, secs, starts)
        if err:
            rejected["0x%x" % va] = "self-check " + err
            continue
        blob += body
        records.append(rec)
    by = dict()
    for r in records:
        c = by.setdefault(r["component"], dict(windows=0, bytes=0))
        c["windows"] += 1
        c["bytes"] += r["bytes"]
    doc = dict(schema_version=1, task="RE-001", target=dict(path=TARGET, sha256=SHA256),
               ledger=str(LEDGER.relative_to(ROOT)), harness=str((W3 / "harness_main").relative_to(ROOT)),
               harness_lock_sha256=sha((W3 / "harness_main/Cargo.lock").read_bytes()),
               toolchain="rustc 1.95.0 (59807616e 2026-04-14); cargo +1.95.0 build --release --locked; RUSTFLAGS=-C save-temps",
               summary=dict(windows=len(records), bytes=sum(r["bytes"] for r in records),
                            raw_equal=sum(r["raw_equal"] for r in records), by_component=by),
               rejected=rejected, records=records)
    (HERE / "bodies.bin").write_bytes(bytes(blob))
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def verify():
    data, secs = load_target()
    starts, _ = registry()
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    blob = (HERE / "bodies.bin").read_bytes()
    for rec in doc["records"]:
        err = check(rec, blob[rec["source_offset"]:rec["source_offset"] + rec["bytes"]], data, secs, starts)
        if err:
            raise SystemExit("%s: %s" % (rec["id"], err))
    return doc


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", metavar="DEPS", help="harness target/release/deps directory")
    args = ap.parse_args()
    if args.write:
        generate(args.write)
    doc = verify()
    print(json.dumps(doc["summary"]), len(doc["rejected"]), "rejected")
