"""Link ThinLTO JSON reader and raw value helpers in node #115."""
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
STARTS = (0x1705750, 0x173e8e0, 0x1db9bd0, 0x1e3dad0, 0x1e3dd50, 0x26e2820,
          0x2f1db00, 0x2f1ee60, 0x3f47e00, 0x47e54b0, 0x5bda010)


def generate(base, directory, image, masked=False):
    prior, frames, links, body, known, callers, proof = C["thin_inputs"](base, directory, image, STARTS, (3, 4))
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

    for packet, h, names in (
        ("json-error-tables-link", "c40e5734c73ce95616de88eeb70a7fb31eef588dfb55c4a335ff1d4e46fb77b0",
            ("invalid_type",)),
        ("json-numeric-link", "b9bc965b444e2c0e122174a507ff7624a69c5f85c1f14731548a8c38843b7d55",
            ("invalid_value",)),
        ("json-integer-parsers-link", "a6833d4339c7d6f6e47927e4a9d4bb4d06f17601427493b7fb0ab8d9828e7975",
            ("parse_integer",)),
        ("json-container-lookahead-link", "0d8f266ba029c76226f4b3bd1187ebf9ca10766ceaa65084ad68715caffafb1a",
            ("has_next_key", "has_next_element")),
    ):
        for w in source(packet, "linked-comparison.json", h)["records"]:
            for role in names:
                if role in w.get("source_symbol", w.get("symbol", "")):
                    peer(role, dict(w, target_body_sha256=w["sha256"]))

    for packet, h, token, role in (
        ("native-libs-wave3-tls", "90a128066e20f5db014047d393de61b8cd505692abcdbdc83f79ed0717c471d5",
         "_rjem_realloc", "_rjem_realloc"),
        ("thinlto-std-vendor", "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5",
         "serde_json5error5Error2io", "io"),
        ("vendor-overflow", "2efba3065019b95e3dcea353d1312c2bd3daaea58cd527f6ee199dcd6f0cbd50",
         "serde_json..read..Read$GT$9parse_str", "parse_str"),
        ("rust-vendor-wave5", "8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
         "response..Response$LT$T$GT$$u20$as$u20$serde_core..ser..Serialize$GT$9serialize", "serialize"),
        ("collections-monomorph", "5b2ec6bb0c153c0be89767b206958a0a217da71a18e18792f6ef63873936ac4b",
         "RawVec$LT$T$C$A$GT$8grow_one", "grow_one"),
    ):
        entries = source(packet+"-census", "census.json", h)
        for w in entries.get("records", entries.get("windows")):
            if w.get("symbol", w.get("source_symbol")).split("17h")[0].endswith(token):
                peer(role, w)

    path = HERE.parent / "RE-002-node115-json-result-thinlto-link/linked-comparison.json"
    raw = path.read_bytes()
    require(digest(raw) == "1ccafe7255c4e8326c47b23745b09add872acfa22fcad3dec400f6d7bd13399b", "Value peers")
    proof["inputs"][str(path.relative_to(HERE.parent))] = digest(raw)
    for t, alt in json.loads(raw)["placement_evidence"]["alternatives"].items():
        if alt["role"] == "serde_json..value..Value$GT$":
            peer("Value", dict(start=int(t), end=int(t)+alt["length"], target_body_sha256=alt["sha256"]))

    got = sections_by_name[".got"]
    slots = {}
    for role in ("invalid_type", "invalid_value", "parse_str", "io", "_rjem_realloc", "grow_one"):
        for slot, value in links.items():
            if value in domains[role] and region(got, slot, 8):
                domains["got/"+role].add(slot)
                slots[slot] = value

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
            if text in (b"u8", b"unit") or text and text.startswith(b"a string"):
                role = "str" if text.startswith(b"a string") else text.decode("ascii")
                domains[role].add(slot-24)
                tables[slot-24] = dict(formatter=ptr, text=text.decode("ascii"))
        if not ro["address"] <= ptr < ro["address"]+ro["size"]:
            continue
        raw = region(dr, slot+8, 16)
        if len(raw) != 16:
            continue
        n, line, column = struct.unpack("<QII", raw)
        if not 16 < n < 512 or column not in (9, 17, 29):
            continue
        path = region(ro, ptr, n)
        if path.endswith(b"/serde_json/src/read.rs") and column in (9, 29):
            role = "read.rs"
        elif path.endswith(b"/serde_core/src/de/value.rs") and column == 17:
            role = "value.rs"
        else:
            continue
        domains[role].add(slot)
        locations[slot] = dict(file=role, line=line, column=column, length=n, address=ptr)

    raw = region(ro, ro["address"], ro["size"])
    for text in {row["text"] for row in tables.values()}:
        if text.startswith('a string "') and text.endswith('"'):
            literal = text[10:-1].encode()
            if len(literal) == 3:
                j = raw.find(literal)
                while j >= 0:
                    domains["literal"].add(ro["address"]+j)
                    j = raw.find(literal, j+1)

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
                    role = "u8" if "next_element_seed" in func[0] else "str"
                elif len(raw) == 24:
                    require(struct.unpack_from("<I", raw, 20)[0] in (9,29), "read.rs column")
                    role = "read.rs"
                else:
                    require(data[p] == 0, "external anonymous object")
                    if "next_element_seed" in func[0]:
                        role = "u8"
                    elif "next_key_seed" in func[0]:
                        role = "unit" if p == 154 else "read.rs"
                    elif "visit_seq" in func[0]:
                        role = "value.rs"
                    else:
                        require("deserialize_str" in func[0], "unknown anonymous object")
                        role = "literal" if p in (185, 196) else "str"
            elif k == 9:
                role, = ["got/"+token for token in ("invalid_type", "invalid_value", "parse_str",
                          "io", "_rjem_realloc", "grow_one") if symbol.split("17h")[0].endswith(token)]
            else:
                require(k == 4 and a == -4, "direct call")
                helper = sections_to_names.get(data[p])
                if "drop_in_place" in symbol:
                    role = "Vec" if "..Vec$" in symbol else "Value"
                else:
                    role, = [suffix for suffix in ("has_next_element", "peek_error", "serialize",
                                "format_escaped_str", "has_next_key", "parse_integer", "fix_position",
                                "peek_invalid_type") if symbol.split("17h")[0].endswith(suffix)]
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

    positions = {}
    for t in sizes[85]:
        outgoing = transfers(t, domains["error"])
        if outgoing:
            domains["fix_position"].add(t)
            positions[t] = outgoing

    # JSON control characters, double quote and backslash.
    alphabet = bytearray(b"u"*32 + bytes(224))
    alphabet[8:14] = b"btnufr"
    alphabet[34], alphabet[92] = 34, 92
    pairs = {}
    escaped = {}
    for slot, table in links.items():
        if region(got, slot, 16) and links.get(slot+8) == table+256 and (
                region(ro, table, 272) == alphabet+b"0123456789abcdef"):
            pairs[slot] = table
    for t in sizes[624]:
        code = body(t)
        loads = {}
        for pc, size, mnemonic, operands in prior["MD"].disasm_lite(code, t):
            if mnemonic == "mov" and size == 7 and "rip" in operands:
                dest = pc+7+struct.unpack_from("<i", code, pc-t+3)[0]
                if dest in pairs or dest-8 in pairs:
                    loads[pc-t] = dest
        if any(left in loads.values() and left+8 in loads.values() for left in pairs):
            domains["format_escaped_str"].add(t)
            escaped[t] = loads
    proof.update(templates=helpers, error_calls=positions, tables=tables, locations=locations,
                 escape_tables=pairs, escape_loads=escaped, got=slots)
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
    projects = (("wave3", "w3_revm41"), ("wave3", "w3_matrix"), ("wave3", "w3_alloy25"))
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
