"""Link the remaining ThinLTO JSON sequence and tuple readers in node #115."""
import argparse
from collections import Counter, defaultdict
import itertools
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE.parent / "RE-002-node115-json-result-thinlto-link/rebuild.py"))
TARGET, digest, require, relocations = [C[k] for k in ("TARGET", "digest", "require", "relocations")]
C["CENSUS"][4] = (
    "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
    "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16",
)
C["CENSUS"][5] = (
    "0de4e72f8d17d30fb6ec964e2b24b36417ee81dd0fc2f6dfc2be05a336433f0b",
    "20e3f60076cbb65eb5865876baddaa6ac937238d5cb2a11fccbeff0489430a54",
)
STARTS = (0x1e2c470, 0x1e2df50, 0x1e2f110, 0x1e32980, 0x1e32e40, 0x1e33ac0,
          0x1e37490, 0x1e398d0, 0x1e39d90, 0x1e3a7f0, 0x1e3b810, 0x1e3c730,
          0x1e3cc80, 0x1e3e8f0, 0x1e40740, 0x1e41190, 0x525de60, 0x525e070, 0x525eba0)


def compare(prior, image, frames, links, callers, proof, domains, roles):
    """Score disjoint references. Repeated uses of the same symbol share a destination."""
    def histogram(fixed, vectors):
        hist = Counter({fixed: 1})
        for values in vectors:
            step = Counter()
            for value, count in Counter(values).items():
                for cost, n in hist.items():
                    step[cost+value] += n*count
            hist = step
        return hist

    def unique(fixed, vectors):
        hist = histogram(fixed, vectors)
        require(hist[0] == 1, "no unique complete placement")
        return [axis.index(0) for axis in vectors], hist

    compare_bytes = C["M"]["compare"]
    plans, winners = {}, {}
    for v, (row, obj, fn) in callers.items():
        fields = relocations(obj, fn)
        data = obj.symbol_bytes(fn)
        saved = proof["prior"][v]["retained"]
        groups = defaultdict(list)
        used = []
        for i, (p, k, a, name) in enumerate(fields):
            used.extend(range(p, p+4))
            if p not in saved:
                groups[k, name].append(i)
        require(len(used) == len(set(used)) and min(used) >= 0 and max(used) < len(data), "field bounds")
        targets = [saved.get(p, v+p-a) for p,k,a,n in fields]
        before = C["link"](v, data, fields, targets)
        require(digest(before) == proof["prior"][v]["sha256"], "prior partial")
        wanted = prior["read_va"](image, v, len(data))
        require(digest(wanted) == row["target_body_sha256"] and
                len(data)-compare_bytes(before, wanted) == proof["prior"][v]["raw_equal_bytes"], "target")
        moving = {j for indices in groups.values() for i in indices for j in range(fields[i][0], fields[i][0]+4)}
        fixed = sum(x != y for j,(x,y) in enumerate(zip(before,wanted,strict=True)) if j not in moving)
        costs, axes, details = [], [], []
        for indices in groups.values():
            role, = {roles[v][fields[i][0]] for i in indices}
            candidates = domains[role]
            require(candidates and len(set(candidates)) == len(candidates), "bad domain "+role)
            values = []
            for dest in candidates:
                differences = 0
                for i in indices:
                    p,k,a,name = fields[i]
                    differences += compare_bytes(struct.pack("<i", dest+a-p-v), wanted[p:p+4])
                values.append(differences)
            costs.append(values)
            axes.append(candidates)
            details.append(dict(role=role, fields=indices, differing=values))

        def bind(indices):
            alt = targets.copy()
            for axis, selection, positions in zip(axes, indices, groups.values(), strict=True):
                for pos in positions:
                    alt[pos] = axis[selection]
            return alt

        selected, hist = unique(fixed, costs)
        combinations = 1
        for axis in axes:
            combinations *= len(axis)
        require(sum(hist.values()) == combinations, "full histogram")
        for i, choice in enumerate(selected):
            details[i]["selected"] = choice
        # Cartesian controls use all axes. Vary up to five per block to
        # keep very wide products tractable and perturb each nontrivial axis.
        controls = []
        for first in range(0, len(axes), 5):
            sample = [[idx, (idx+1) % len(axis)] if first <= j < first+5 and len(axis) > 1 else [idx]
                      for j,(idx,axis) in enumerate(zip(selected, axes, strict=True))]
            tests = {}
            for mode, multiplicity in (("unique", 1), ("absent", 0), ("duplicate", 2)):
                indices = [ix.copy() for ix in sample]
                target = bytearray(wanted)
                if mode == "absent":
                    target[next(i for i in range(len(data)) if i not in used)] ^= 1
                if mode == "duplicate":
                    indices[first].append(selected[first])
                vectors = [[axis[ix] for ix in sample_i] for axis, sample_i in zip(costs, indices, strict=True)]
                brute = Counter(compare_bytes(C["link"](v, data, fields, bind(trial)), target)
                                for trial in itertools.product(*indices))
                constant = fixed+int(mode == "absent")
                require(brute == histogram(constant, vectors) and brute[0] == multiplicity, "Cartesian sample")
                if multiplicity != 1:
                    try:
                        unique(constant, vectors)
                    except ValueError as exc:
                        require(str(exc) == "no unique complete placement", "failure type")
                    else:
                        raise ValueError("accepted ambiguity")
                tests[mode] = dict(sorted(brute.items()))
            controls.append(dict(first=first, tests=tests))
        winners[v] = [[b] for b in bind(selected)]
        plans[v] = dict(axes=details, fixed=fixed, combinations=dict(sorted(hist.items())), controls=controls)
    proof.update(domains=domains, placements=plans)
    result = C["evaluate"](prior, image, frames, links, callers, winners, proof)
    return result


def generate(base, directory, image, masked=False):
    prior, frames, links, body, known, callers, proof = C["thin_inputs"](base, directory, image, STARTS, (3, 4, 5))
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

    constructors = source("json-reader-error-copies-link", "linked-comparison.json",
                          "f20d020d4878ae314a0aaf7e9dfaa98a583e2c130c9cf98b62cbd2a4d80902e2")
    for w in constructors["records"]:
        if w["length"] in (71, 102):
            peer("peek_error" if w["length"] == 102 else "error", dict(w, target_body_sha256=w["sha256"]))
    claims = source("collections-monomorph-census", "census.json",
                    "5b2ec6bb0c153c0be89767b206958a0a217da71a18e18792f6ef63873936ac4b")
    for w in claims["windows"]:
        label = w["source_symbol"]
        if "12insert_entry" in label and "VacantEntry" in label:
            peer("insert_entry", w)
        if "BTreeMap" in label and "4drop" in label:
            peer("drop", w)
    wave = source("thinlto-wave4-census", "census.json", C["CENSUS"][4][0])
    for w in wave["records"]:
        if "12insert_entry" in w["symbol"] and "VacantEntry" in w["symbol"]:
            peer("insert_entry", w)
    residual = source("sysroot-residual-census", "census.json",
                      "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf")
    for w in residual["records"]:
        if "BTreeMap" in w["symbol"] and "drop_in_place" in w["symbol"]:
            peer("drop", w)
    iterators = source("wave20-sysroot-mono-census", "windows.json",
                       "b799fa86cbff9550b214658514f1a2268812603a9e58362b1758470e1b551abe")
    for w in iterators['windows']:
        if "btree" in w["label"] and "dying_next" in w["label"]:
            peer("dying_next", w)
    array = source("rmp-serde-json-monomorph-census", "census.json",
                   "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987")
    file = base / "RE-002-node115-rmp-serde-json-monomorph-census/bodies.bin"
    blob = file.read_bytes()
    require(digest(blob) == "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67", "Wave 13")
    proof["inputs"][str(file.relative_to(base))] = digest(blob)
    for w in array["windows"]:
        if "14invalid_length" in w["source_symbol"]:
            v, j = w["start"], w["source_body_offset"]
            code = bytearray(body(v))
            for ref in w["relocations"]:
                p = ref["offset"]
                require(ref["width"] == 4 and ref["type"] in (2,4,9), "invalid_length fields")
                code[p:p+4] = bytes(4)
            require(blob[j:j+len(code)] == code and digest(code) == w["source_body_sha256"], "invalid_length")
            domains["invalid_length"].add(v)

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

    locations = {}
    tables = {}
    for slot, ptr in links.items():
        if ptr in frames and region(dr, slot-24, 24) == struct.pack("<QQQ", 0, 0, 1):
            text = formatter(ptr)
            if text == b"a sequence" or text and text.startswith(b"an array of length "):
                role = "sequence" if text == b"a sequence" else "array"
                domains[role].add(slot-24)
                tables[slot-24] = dict(formatter=ptr, text=text.decode("ascii"))
        if not ro["address"] <= ptr < ro["address"]+ro["size"]:
            continue
        raw = region(dr, slot+8, 16)
        if len(raw) != 16:
            continue
        n, line, column = struct.unpack("<QII", raw)
        if not 16 < n < 512 or column not in (9, 17):
            continue
        path = region(ro, ptr, n)
        if path.endswith(b"/serde_json/src/read.rs") and column == 9:
            role = "read.rs"
        elif path.endswith(b"/serde_json/src/de.rs") and column == 17:
            role = "de.rs"
        else:
            continue
        domains[role].add(slot)
        locations[slot] = dict(file=role, line=line, column=column, length=n, address=ptr)

    sizes = defaultdict(list)
    for t, f in frames.items():
        if t not in callers:
            sizes[f["end"]-t].append(t)

    helpers, roles = {}, {}
    for v, (row, obj, func) in callers.items():
        require(row["crate"] == "serde_json" and row["dependency"] == "vendored-crates", "JSON only")
        sections_to_names = {s[2]: s for s in obj.syms if s[1] == 2 and s[2] and s[4]}
        data = {p: ref[2] for p,k,a,ref in obj.rels(func[2])}
        roles[v] = {}
        for p, k, a, symbol in relocations(obj, func):
            if p in proof["prior"][v]["retained"]:
                continue
            if k == 2:
                raw = obj.section(data[p])
                if len(raw) == 32:
                    require(raw == struct.pack("<4Q", 0,0,1,0), "Expected header")
                    role = "sequence" if "deserialize_seq" in func[0] else "array"
                else:
                    require(len(raw) == 24, "Location")
                    column = struct.unpack_from("<I", raw, 20)[0]
                    role = {9: "read.rs", 17: "de.rs"}[column]
            else:
                require(k == 4 and a == -4, "direct call")
                helper = sections_to_names.get(data[p])
                if "drop_in_place" in symbol:
                    require(helper, "local cleanup")
                    role = "result/"+str(helper[4]) if "result..Result" in symbol else "code"
                else:
                    role, = [suffix for suffix in ("has_next_element", "peek_error", "visit_seq",
                                "deserialize_number", "insert_entry", "dying_next", "drop", "end_seq",
                                "fix_position", "peek_invalid_type", "invalid_length")
                             if symbol.split("17h")[0].endswith(suffix)]
                key = row["cgu"]+"/"+str(data[p])
                if helper and key not in helpers:
                    template = obj.symbol_bytes(helper)
                    fields = relocations(obj, helper)
                    hits = []
                    for q in sizes[len(template)]:
                        block = bytearray(body(q))
                        for j, kind, add, name in fields:
                            require(kind in (2,4,9) and template[j:j+4] == bytes(4), "helper operands")
                            block[j:j+4] = bytes(4)
                        if block == template:
                            hits.append(q)
                    helpers[key] = dict(role=role, symbol=helper[0], length=len(template), fields=fields,
                                        sha256=digest(template), candidates=sorted(hits))
                    domains[role].update(hits)
            roles[v][p] = role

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

    # Alternative compiler forms are admitted by independent outgoing calls.
    alternatives = {}
    for n, group in sizes.items():
        checks = []
        if n == 85:
            checks.append(("fix_position", "error"))
        if 256 <= n < 768:
            checks.append(("visit_seq", "has_next_element"))
        if 256 <= n < 2048:
            checks.append(("deserialize_number", "peek_error"))
        if "result/"+str(n) in domains:
            checks.append(("result/"+str(n), "code"))
        for role, callee in checks:
            for t in group:
                outgoing = transfers(t, domains[callee])
                if outgoing:
                    domains[role].add(t)
                    alternatives.setdefault(role, {})[t] = outgoing
    proof.update(templates=helpers, alternatives=alternatives, tables=tables, locations=locations)
    domains = {k: sorted(v) for k,v in domains.items()}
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
    return compare(prior, image, frames, links, callers, proof, domains, roles)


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
    projects = (("wave3", "w3cs"), ("wave3", "w3_matrix"), ("wave5", "w5_serde_http"))
    image = (base.parents[1] / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115")
    with tempfile.TemporaryDirectory() as tmp:
        directory = args.objects
        if not directory:
            out = (args.build_dir or Path(tmp)).resolve()
            for group, name in projects:
                harness = base / f"RE-002-node115-thinlto-{group}-census" / name
                subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j1", "--release",
                                "--manifest-path", harness / "Cargo.toml", "--target", "x86_64-unknown-linux-gnu",
                                "--target-dir", out], check=True, env=dict(os.environ, RUSTFLAGS="-C save-temps"))
            directory = out / "x86_64-unknown-linux-gnu/release/deps"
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
