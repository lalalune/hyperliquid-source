"""Link ThinLTO JSON error constructors in node #115."""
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
STARTS = (0x15b0c90, 0x15b11b0, 0x2e31cc0, 0x2e326a0, 0x46f38d0, 0x4fb3a80, 0x4fb3d50)


def generate(base, directory, image, masked=False):
    prior, frames, links, body, known, callers, proof = C["thin_inputs"](base, directory, image, STARTS, (2, 3, 4))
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

    for packet, h, tokens in (
        ("json-error-tables-link", "c40e5734c73ce95616de88eeb70a7fb31eef588dfb55c4a335ff1d4e46fb77b0",
         {"serde_json5error10make_error": "make_error", "ErrorCode$u20$as$u20$core..fmt..Display": "Display"}),
        ("wave20-alloc-drop-link", "fbce3bfb50f079d46594745d5dccb14ae3f8ed389cce4680caddd9e8ffaff38b",
         {"drop_in_place$LT$std..io..error..Error$GT$": "io"}),
        ("json-io-cleanups-link", "2c47d3b1b2e555b99b7171a17051fc8fb18f560374396df5127826ecd03a7249",
         {"drop_in_place$LT$serde_json..error..Error$GT$": "json"}),
    ):
        for w in source(packet, "linked-comparison.json", h)["records"]:
            for token, role in tokens.items():
                if token not in w["source_symbol"]:
                    continue
                t = int(w["id"].rsplit("-", 1)[1], 16)
                require(frames[t]["end"] == t+w["length"] and digest(body(t)) == w["sha256"], "first peer")
                domains[role].add(t)

    got = sections_by_name[".got"]
    slots = {}
    for slot, value in links.items():
        if region(got, slot, 8):
            for role in ("make_error", "Display"):
                if value in domains[role]:
                    slots[slot] = value
                    domains["got/"+role].add(slot)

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

    sizes = (25, 27, 27, 29, 34, 34)
    writer, debug, messages, locations = {}, {}, {}, {}
    for slot, ptr in links.items():
        if ptr in frames and ptr not in callers:
            if region(dr, slot+8, 16) == struct.pack("<QQ", 24, 8):
                members = [links.get(slot+i) for i in (0,24,32,40)]
                if all(x in frames and x not in callers for x in members):
                    writer[slot] = members
                    domains["writer"].add(slot)
            if region(dr, slot-24, 24) == struct.pack("<QQQ", 0, 0, 1) and formatter(ptr) == b"Error":
                debug[slot-24] = ptr
                domains["debug"].add(slot-24)
        if not ro["address"] <= ptr < ro["address"]+ro["size"]:
            continue
        if region(ro, ptr, sizes[0]) == b"invalid IP address syntax":
            addrs = [links.get(slot+8*i, 0) for i in range(len(sizes))]
            texts = [region(ro, a, n) for a, n in zip(addrs, sizes, strict=True)]
            if all(x.startswith(b"invalid ") and x.endswith(b" syntax") for x in texts):
                messages[slot] = dict(pointers=addrs, text=[x.decode("ascii") for x in texts])
                domains["messages"].add(slot)
        raw = region(dr, slot+8, 16)
        if len(raw) == 16:
            n, line, column = struct.unpack("<QII", raw)
            if 16 < n < 512 and column == 14 and region(ro, ptr, n).endswith(b"/library/alloc/src/string.rs"):
                locations[slot] = dict(line=line, column=column, length=n, address=ptr)
                domains["location"].add(slot)

    literals = {"lengths": struct.pack("<6Q", *sizes), "numbered": b"\xc0\t at line \xc0\x08 column \xc0\0",
                "simple": b"\xc0\0", "panic": b"a Display implementation returned an error unexpectedly"}
    data = region(ro, ro["address"], ro["size"])
    for role, literal in literals.items():
        j = data.find(literal)
        while j >= 0:
            domains[role].add(ro["address"]+j)
            j = data.find(literal, j+1)

    # Outside adapter shapes for &T, an indexed format table, and
    # constant strings. No measured address can enter these domains.
    for t, f in frames.items():
        if t in callers:
            continue
        n = f["end"]-t
        if n == 9 and body(t).startswith(b"\x48\x8b\x3f\xff\x25"):
            slot = t+n+struct.unpack_from("<i", body(t), 5)[0]
            if region(got, slot, 8) and links.get(slot) in frames:
                domains["ref_fmt"].add(t)
        if n == 43 and body(t)[-6:-4] == b"\xff\x25":
            slot = t+n+struct.unpack_from("<i", body(t), 39)[0]
            if region(got, slot, 8) and links.get(slot) in frames:
                domains["table_fmt"].add(t)
        if n == 25 and formatter(t):
            domains["literal_fmt"].add(t)

    roles = {}
    for v, (row, obj, func) in callers.items():
        require(row["crate"] == "serde_json" and row["dependency"] == "vendored-crates" and
                "de..Error$GT$6custom" in func[0], "JSON constructors only")
        sections = {p: ref[2] for p,k,a,ref in obj.rels(func[2])}
        roles[v] = {}
        for p, k, a, symbol in relocations(obj, func):
            if p in proof["prior"][v]["retained"]:
                continue
            require(a == -4, "addend")
            if k == 2:
                sec = sections[p]
                raw = obj.section(sec)
                internal = [(j,l,b) for j,l,b,x in obj.rels(sec)] if sec else []
                if not sec:
                    if "fmt..Display" in symbol:
                        role = {77: "ref_fmt", 140: "table_fmt", 199: "literal_fmt"}[p]
                    else:
                        require(symbol.startswith("anon."), "external format bytes")
                        role = "numbered" if func[4] == 410 else "simple"
                elif raw == literals["panic"]:
                    role = "panic"
                elif raw == literals["lengths"]:
                    role = "lengths"
                elif raw == bytes(48):
                    require(sorted(internal) == [(i,1,0) for i in range(0,48,8)], "six pointers")
                    role = "messages"
                elif len(raw) == 48:
                    require(raw == struct.pack("<6Q", 0,24,8,0,0,0) and
                            sorted(internal) == [(i,1,0) for i in (0,24,32,40)], "writer table")
                    role = "writer"
                elif len(raw) == 32:
                    require(raw == struct.pack("<4Q", 0,0,1,0) and internal == [(24,1,0)], "error table")
                    role = "debug"
                else:
                    require(raw == struct.pack("<QQII", 0,75,2916,14) and internal == [(0,1,0)], "panic location")
                    role = "location"
            elif k == 9:
                role, = ["got/"+token for token in ("make_error", "Display") if token in symbol]
            else:
                require(k == 4 and "drop_in_place" in symbol, "direct cleanup")
                role, = [name for mod,name in (("std..io..error..Error", "io"), ("serde_json..error..Error", "json"))
                         if mod in symbol]
            roles[v][p] = role

    proof.update(writers=writer, debug=debug, messages=messages, locations=locations,
                 literals={k:v.hex() for k,v in literals.items()}, got=slots)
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
    projects = (("std-vendor", "sv1"), ("std-vendor", "sv2"), ("wave3", "w3cs"), ("wave3", "w3_alloy25"))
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
