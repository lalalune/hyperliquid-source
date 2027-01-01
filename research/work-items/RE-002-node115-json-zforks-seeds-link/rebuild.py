"""Link JSON readers, seeds and error adapters in node #115."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE.parent / "RE-002-node115-json-sequence-thinlto-link/rebuild.py"))
C, TARGET, digest, require, relocations, compare = [V[k] for k in
    ("C", "TARGET", "digest", "require", "relocations", "compare")]
STARTS = (0x15965d0, 0x15b0f40, 0x15b1080, 0x16c05a0, 0x1742120, 0x1742410,
          0x1db9dd0, 0x1dba750, 0x1dbb170, 0x1dbbef0, 0x1dbdd40, 0x1e3e5e0,
          0x282bb80, 0x2e31da0, 0x2e31ee0, 0x2e32040, 0x2e321a0, 0x2e324f0,
          0x3f47ec0, 0x3f4ad00, 0x3f4ada0, 0x3f4ba40, 0x3f4c500, 0x3fd1e90,
          0x3fd2570, 0x46f3410, 0x46f3660, 0x46f37a0, 0x4ee5460, 0x4fb3c20,
          0x4fb3ec0, 0x525f7d0, 0x525f900)
CENSUS = {
    2: ("b3f643823291f485f50fada6b8d3040aa80759934ef1a6b4316b8c290d7f3795",
        "20a6f0573c55034edf1852520f65e2d48d6efd59b377861e699575da3a92bac6"),
    3: ("1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
        "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88"),
}


def generate(base, directory, image, masked=False):
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    link = C["link"]
    inputs, objects, hashes, callers, archived, aliases = {}, {}, {}, {}, {}, {}

    def archive(path, expected):
        raw = path.read_bytes()
        require(digest(raw) == expected, "archive "+path.name)
        root = base if path.is_relative_to(base) else HERE.parent
        inputs[str(path.relative_to(root))] = expected
        return raw

    ext = base / "RE-002-node115-thinlto-external-slots-link"
    bindings = json.loads(archive(ext / "bindings.json",
        "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    known = {(k, n): d for k, n, d in bindings["bindings"]}
    path = base / "RE-002-i3929-zforks-vendor-peer-relocations"
    report = json.loads(archive(path / "comparison.json",
        "93db59eddb1a06583631af54d9af4df4acae04b42a423f2e86a489810d8c8e7a"))
    placed = archive(path / "placed.bin", "c3654b413fa3725d7cc2b8e00801cb52b057da7e9928f3b03d20b10aa630dbf1")
    require(report["target_sha256"] == TARGET and report["placed_sha256"] == digest(placed), "peer report")
    history = {r["start"]: (i,r) for i,r in enumerate(report["records"])}
    rows = []
    for wave, (rh, bh) in CENSUS.items():
        root = base / f"RE-002-node115-zforks-wave{wave}-byte-matches"
        survey = json.loads(archive(root / "records.json", rh))
        require(survey["target"]["sha256"] == TARGET, "census")
        rows.extend(survey["records"])
        blob = archive(root / "bodies.bin", bh)
        locks = {x["bin_name"]: x for x in survey["locks"]}
        for i, w in enumerate(survey["records"]):
            v = w["start"]
            if v not in STARTS:
                continue
            n = w["end"]-v
            require(w["crate"] == "serde_json" and w["dependency"] == "vendored-crates", "JSON")
            name, binary = w["cgu"], w["bin_name"]
            if name not in objects:
                path = root / binary.removeprefix("zforks_") / "Cargo.lock"
                archive(path, locks[binary]["sha256"])
                raw = (directory / f"w{wave}" / name).read_bytes()
                objects[name] = prior["NAME"]["Object"](raw)
                hashes[name] = digest(raw)
            obj = objects[name]
            fn, = [s for s in obj.syms if s[0] == w["symbol"] and s[1] == 2 and s[2] and s[4] == n]
            raw = obj.symbol_bytes(fn)
            j = w["source_offset"]
            require(raw == blob[j:j+n] and digest(raw) == w["source_body_sha256"], "census body")
            fields = relocations(obj, fn)
            require([dict(offset=p, width=4, kind=k, addend=a) for p,k,a,f in fields] ==
                    w["relocations"], "compiler fields")
            uid = survey["window_prefix"]+w["dependency"]+f"-{v:x}"
            saved = {}
            before = raw
            source = dict(wave=wave, index=i, object=name, retained=saved)
            if v in history:
                ix, r = history[v]
                require(r["id"] == uid and r["end"] == v+n and r["target_body_sha256"] == w["target_body_sha256"]
                        and r["unlinked_sha256"] == digest(raw), "peer identity")
                unplaced = {q["offset"] for q in r["relocations"]}
                require([q for q in w["relocations"] if q["offset"] in unplaced] ==
                        r["relocations"], "peer remaining")
                for (p,k,a,s), t in zip(fields, r["destinations"], strict=True):
                    if p not in unplaced:
                        saved[p] = t
                before = link(v, raw, fields, [saved.get(p,v+p-a) for p,k,a,s in fields])
                j = r["source_offset"]
                require(before == placed[j:j+n] and digest(before) == r["source_body_sha256"], "peer bytes")
                source.update(peer_index=ix, rejected_trial=r["trial_sha256"], source_offset=j)
            source.update(sha256=digest(before))
            archived[v] = source
            aliases[v] = dict(candidates=w["candidate_symbols"], count=w["identical_source_count"])
            callers[v] = (dict(w, id=uid, source_symbol=fn[0], relocations=[
                dict(offset=p, width=4, type=k, addend=a) for p,k,a,f in fields]), obj, fn)
    require(len(callers) == len(STARTS), "complete cohort")
    frames, links, body, _ = C["prepare"](base, image, prior, archive, callers)
    old_peers = {v:r["peer"] for v, (i,r) in history.items() if v in callers}
    overlap = sorted(set(old_peers.values()).intersection(callers))
    prior_witnesses = sorted(set(c for c,*_ in report["witnesses"]).intersection(callers))
    require(len(old_peers) == 20 and len(overlap) == 12 and len(prior_witnesses) == 13, "history")
    proof = dict(inputs=inputs, objects=hashes, prior=archived, aliases=aliases,
                 historical_peers=old_peers, historical_overlap=overlap,
                 historical_witnesses=prior_witnesses)
    from elf_index import sections
    sections_by_name = {s["name"]: s for s in sections(image)}
    ro = sections_by_name[".rodata"]
    dr = sections_by_name[".data.rel.ro"]

    def region(section, p, n):
        index = p-section["address"]
        if index < 0 or index+n > section["size"]:
            return b""
        offset = section["offset"]+index
        return image[offset:offset+n]

    def source(name, report, expected):
        path = base / f"RE-002-node115-{name}" / report
        data = path.read_bytes()
        require(digest(data) == expected, "prior "+name)
        proof["inputs"][str(path.relative_to(base))] = expected
        return json.loads(data)

    domains = defaultdict(set)
    def peer(role, row):
        v = row["start"]
        if v in callers:
            return
        require(frames[v]["end"] == row["end"] and
                digest(body(v)) == row["target_body_sha256"], "peer function")
        domains[role].add(v)

    collections = source("collections-monomorph-census", "census.json",
                         "5b2ec6bb0c153c0be89767b206958a0a217da71a18e18792f6ef63873936ac4b")
    for w in collections["windows"]:
        if "7reserve21do_reserve_and_handle" in w["source_symbol"]:
            peer("reserve", w)
    for w in rows:
        if "12ignore_value" in w["symbol"] and w["crate"] == "serde_json":
            peer("ignore_value", w)
        if "Visitor$GT$9visit_str" in w["symbol"] and w["end"]-w["start"] == 264:
            peer("visit_str", w)

    for name, sha, keys in (
        ("reader-slots", "a1ba2b4c1af9740bb5f96b6704ead4964a6de65ff93874f75eaa3856ab837bb2",
         ("peek_error", "error", "has_next_key", "peek_invalid_type", "fix_position", "got/parse_str", "read.rs")),
        ("error-thinlto", "d1557df703da17e8464d009cfaab50b112913ba5f32b70228c749642f2622f9c",
         ("writer", "debug", "location", "panic", "got/make_error")),
    ):
        file = HERE.parent / f"RE-002-node115-json-{name}-link/linked-comparison.json"
        project = json.loads(archive(file, sha))
        require(project["target_sha256"] == TARGET, "peer domain target")
        candidates = project["placement_evidence"]["domains"]
        for k in keys:
            require(all(q not in callers for q in candidates[k]), "outside domain")
            domains[k].update(candidates[k])

    def formatter(t):
        if t not in frames or t in callers or frames[t]["end"]-t != 25:
            return None
        raw = body(t)
        if (raw[:14] != bytes.fromhex("488b3e488b4608488b4018488d35") or
                raw[18] != 0xba or raw[23:] != b"\xff\xe0"):
            return None
        off = struct.unpack_from("<i", raw, 14)[0]
        size = struct.unpack_from("<I", raw, 19)[0]
        return region(ro, t+18+off, size)

    tables = {}
    locations = {}
    for slot, t in links.items():
        if t in frames and t not in callers and region(dr, slot-24, 24) == struct.pack("<3Q", 0, 0, 1):
            if formatter(t) == b"a boolean":
                role = "bool"
            elif frames[t]["end"]-t == 51:
                role = "string"
            else:
                continue
            tables[slot-24] = t
            domains[role].add(slot-24)
        if (t in frames and t not in callers and frames[t]["end"]-t == 51 and
                region(dr, slot-16, 16) == struct.pack("<QQ", 24,8) and
                region(dr, slot-24, 8) == bytes(8) and slot-24 not in links):
            domains["string"].add(slot-24)
            tables[slot-24] = t
        if region(dr, slot+8, 16) == struct.pack("<QII", 62,446,18) and (
                region(ro, t, 62).endswith(b"/chrono/src/format/mod.rs")):
            locations[slot] = t
            domains["chrono"].add(slot)

    def transfers(t, destinations):
        b = body(t)
        hits = []
        start = b.find(b"\xe8")
        while 0 <= start <= len(b)-5:
            q = t+start+5+struct.unpack_from("<i", b, start+1)[0]
            if q in destinations:
                hits.append((start, q))
            start = b.find(b"\xe8", start+1)
        if not hits:
            return []
        decoded = {pc-t for pc, n, opcode, args in prior["MD"].disasm_lite(b, t)
                   if opcode == "call" and n == 5}
        return [h for h in hits if h[0] in decoded]

    helpers = {}
    for t, f in frames.items():
        if t in callers or not 1024 <= f["end"]-t <= 16384:
            continue
        a = transfers(t, domains["peek_error"])
        if a:
            b = transfers(t, domains["has_next_key"])
            if b:
                helpers[t] = dict(peek=a, key=b)
                domains["visitor"].add(t)

    data = region(ro, ro["address"], ro["size"])
    literals = {}
    def literal(q):
        name = "literal/"+q.hex()
        if name not in literals:
            require(q and len(q) < 128, "literal extent")
            j = data.find(q)
            while j >= 0:
                domains[name].add(ro["address"]+j)
                j = data.find(q, j+1)
            literals[name] = q.hex()
        return name

    error_text = {
        (313,111): b"\x17invalid hex character: \xc0\x05, at \xc0\0",
        (313,214): b"0x prefix is missing", (313,225): b"0x prefix is missing",
        (347,59): b"Odd number of digits", (347,138): b"\x12Invalid character \xc0\r at position \xc0\0",
        (347,209): b"Invalid string length",
        (303,64): b"input is out of range", (303,78): b"premature end of input",
        (303,92): b"input is not enough for unique date and time",
        (303,106): b"input contains invalid characters",
        (303,120): b"no possible date and time matching input",
        (303,134): b"trailing input", (303,148): b"bad or unsupported format string",
        (303,245): b"internal error: entered unreachable code",
    }
    roles = {}
    tables_checked = {}
    for v, (w, obj, fn) in callers.items():
        sections = {p: ref for p,k,a,ref in obj.rels(fn[2])}
        roles[v] = {}
        for p, k, a, sym in relocations(obj, fn):
            if (k, sym) in known:
                role = "external/"+sym
                domains[role].add(known[k,sym])
            elif k == 9:
                role, = ["got/"+token for token in ("make_error", "parse_str") if token in sym]
            elif k == 4:
                end = sym.split("17h")[0]
                token, = [s for s in ("error", "peek_error", "has_next_key", "peek_invalid_type",
                           "fix_position", "visit_str", "ignore_value", "deserialize_struct",
                           "deserialize_str", "deserialize", "do_reserve_and_handle")
                          if end.endswith(str(len(s))+s)]
                role = ("reserve" if token == "do_reserve_and_handle" else
                        "visitor" if token.startswith("deserialize") else token)
            else:
                require(k == 2, "PC32 data")
                ref = sections[p]
                sec = ref[2]
                raw = obj.section(sec)
                if not sec:
                    role = "chrono" if (fn[4],p) == (303,252) else literal(error_text[fn[4],p])
                elif sym.startswith(".LCPI"):
                    role = literal(raw[ref[3]:ref[3]+16])
                elif raw.startswith(b"could not convert slice to array"):
                    role = literal(raw[:32])
                elif raw.startswith(b"a Display implementation returned an error unexpectedly"):
                    role = "panic"
                elif raw == bytes(32):
                    fields = [(x,b) for x,l,b,s in obj.rels(sec) if l == 2 and s[2] == fn[2]]
                    require([x for x,b in fields] == list(range(0,32,4)), "jump table")
                    role = "switch"
                    if not tables_checked:
                        for j, (disp,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
                            start = ro["address"]+4*j
                            t = start+disp-fields[0][1]
                            if t not in frames or frames[t]["end"]-t != fn[4]:
                                continue
                            unit = b"".join(struct.pack("<i", t+b-start-x) for x,b in fields)
                            if data[j*4:j*4+32] == unit:
                                domains[role].add(start)
                                tables_checked[start] = dict(owner=t, fields=fields)
                    require(all(e["fields"] == fields for e in tables_checked.values()), "consistent switch")
                elif raw == struct.pack("<6Q", 0,24,8,0,0,0):
                    role = "writer"
                elif raw == struct.pack("<4Q", 0,24,8,0):
                    role = "string"
                elif raw == struct.pack("<4Q", 0,0,1,0):
                    role = ("debug" if "6custom" in fn[0] else
                            "bool" if "deserialize_bool" in fn[0] else "string")
                else:
                    require(len(raw) == 24, "location")
                    role = {9: "read.rs", 14: "location"}[struct.unpack_from("<I",raw,20)[0]]
            roles[v][p] = role
    proof.update(tables=tables, locations=locations, helpers=helpers, literals=literals, switches=tables_checked)
    domains = {k: sorted(v) for k,v in domains.items()}
    require(all(t not in callers for options in domains.values() for t in options), "disjoint candidates")
    def fingerprint():
        metadata = json.dumps([domains, roles, proof], sort_keys=True, separators=(",", ":")).encode()
        return digest(metadata)
    if masked:
        return fingerprint()
    # Independently repeat every candidate derivation after replacing
    # all measured text. The original signed image remains unmodified.
    alternate = bytearray(image)
    text = sections_by_name[".text"]
    delta = text["offset"]-text["address"]
    for v in STARTS:
        end = frames[v]["end"]
        alternate[v+delta:end+delta] = b"\xa5"*(end-v)
    candidate_digest = fingerprint()
    require(generate(base, directory, bytes(alternate), masked=True) == candidate_digest,
            "candidate generation depends on measured bodies")
    proof["withheld"] = dict(replaced_bytes=sum(frames[v]["end"]-v for v in STARTS),
                             candidate_sha256=candidate_digest, replacement_byte=165)
    for v, (w, obj, fn) in callers.items():
        target = prior["read_va"](image, v, w["end"]-v)
        raw = obj.symbol_bytes(fn)
        n = sum(x == y for x,y in zip(target, raw, strict=True))
        w["raw_equal_bytes"] = n
        arch = archived[v]
        if v in history:
            ix,r = history[v]
            require(r["before_raw_equal_bytes"] == n, "peer before")
            n = r["raw_equal_bytes"]
        arch["raw_equal_bytes"] = n
    # Some inputs also served as held-out peers in the historical
    # packet. Re-solve all positions, including every historical field,
    # from independent candidates and the original compiler sections.
    originals = {}
    for v, (w, obj, fn) in callers.items():
        originals[v] = dict(archived[v], retained={}, sha256=w["source_body_sha256"],
                            raw_equal_bytes=w["raw_equal_bytes"])
    results = compare(prior, image, frames, links, callers, dict(proof, prior=originals), domains, roles)
    output = json.loads(results["linked-comparison.json"])
    output["placement_evidence"]["prior"] = archived
    for row in output["records"]:
        saved = archived[row["start"]]["retained"]
        for field, ref, dest in zip(row["fields"], row["references"], row["bindings"], strict=True):
            if field[0] in saved:
                require(saved[field[0]] == dest, "independent historical assignment")
                ref["method"] = "independently confirmed peer"
    results["linked-comparison.json"] = (json.dumps(output, separators=(",", ":"), sort_keys=True)+"\n").encode()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    projects = ((2, "w2_revm40"), (2, "w2_alloy_evm"), (3, "w3_sys_codec"))
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects
        if not directory:
            out = (args.build_dir or Path(tmp)).resolve()
            for group, name in projects:
                harness = base / f"RE-002-node115-zforks-wave{group}-byte-matches" / name
                subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j1", "--release",
                                "--manifest-path", harness / "Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                                "--target-dir", out / f"target{group}"], check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
                link = out / f"w{group}"
                if not link.exists():
                    link.symlink_to(out / f"target{group}/x86_64-unknown-linux-gnu/release/deps")
            directory = out
        results = generate(base, directory, image)
    from byte_progress import load_registry
    path = (args.registry or base.parent / "byte-windows.json").resolve()
    output = json.loads(results["linked-comparison.json"])
    windows = load_registry(path.parents[1], path)["windows"]
    for r in output["records"]:
        row, = [w for w in windows if w["target"] == "node115" and
                r["start"] < w["end"] and w["start"] < r["end"]]
        require(all(row[k] == r[k] for k in ("id", "start", "end", "dependency")) and
                r["sha256"] == row["target_body_sha256"], "registry identity")
    print("node #115", TARGET)
    print(len(output["records"]), "FDEs,", output["raw_equal_before"], "before,", output["bytes"], "after")
    print(sum(w["raw_equal_bytes"] for w in output["placement_evidence"]["prior"].values()), "prior,",
          sum(len(w["retained"]) for w in output["placement_evidence"]["prior"].values()), "confirmed earlier assignments")
    print(sum(sum(trial["combinations"].values()) for trial in output["placement_evidence"]["placements"].values()), "combinations scored additively,",
          len(output["reference_groups"]), "references,",
          sum(r["wrong_binding_mismatches"] for r in output["records"]), "shifted operand differences")
    for name, blob in results.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay "+name)
        print(digest(blob), name)


if __name__ == "__main__":
    main()
