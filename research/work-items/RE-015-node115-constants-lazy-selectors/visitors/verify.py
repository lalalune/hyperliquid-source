"""Issue #3909. Link the three consumers of the other AwsName array."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
PARENT = runpy.run_path(str(HERE.parent / "verify.py"))
ROOT, digest, require = (PARENT[k] for k in ("ROOT", "digest", "require"))
NAMES = runpy.run_path(str(HERE.parent / "names/verify.py"))
CASES = {0x14BF120: ("visit_bytes", 132), 0x14C07C0: ("visit_str", 139),
         0x14C12B0: ("visit_str", 132)}
PEERS = {132: 0x14BE010, 139: 0x14BE0B0}
FIRST = ITEMS / "RE-001-node115-first-party-byte-census/census.json"
WAVE = ITEMS / "RE-001-node115-first-party-serde-wave3-census/census.json"
VENDOR = ITEMS / "RE-002-node115-rmp-serde-json-monomorph-census/census.json"


def build(out):
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(HERE / name, out / name)
    (out / "src").mkdir()
    shutil.copyfile(HERE / "probe.rs", out / "src/main.rs")
    src = (ROOT / "src/global-constants/src/aws_name.rs").read_text()
    variants = src.split("aws_names! {", 1)[1].split("}", 1)[0]
    (out / "src/variants.rs").write_text(
        "#[derive(serde::Deserialize)]\nenum AwsName {"+variants+"}\n")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                   cwd=out, check=True, env=dict(os.environ, RUSTFLAGS="-Csave-temps",
                                                CARGO_TARGET_DIR=str(out / "target")))
    return out / "target/release/deps"


def place(start, raw, fields):
    body = bytearray(raw)
    end = 0
    for o, k, a, dest in fields:
        require(end <= o <= len(raw)-4 and raw[o:o+4] == bytes(4), "field")
        require(k in (2, 4, 9), "relocation kind")
        struct.pack_into("<i", body, o, dest+a-start-o)
        end = o+4
    return bytes(body)


def jump_block(obj, sym, start, ro, data):
    # For every signed rodata word at P, test S + A - P using the first
    # compiler addend, then require the entire sequence to select one base.
    jt = list(obj.rels(sym[2]))[0][3][2]
    storage = obj.section(jt)
    addends = []
    for pos, k, add, ref in obj.rels(jt):
        require((pos, k, ref[2]) == (len(addends)*4, 2, sym[2]), "jump relocation")
        addends.append(add)
    require(storage == bytes(4*len(addends)) and addends, "table extent")
    delta = start+addends[0]-ro
    matches = []
    for i, (word,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
        if word+4*i == delta:
            base = ro+4*i
            linked = b"".join(struct.pack("<i", start+a-base-4*j) for j, a in enumerate(addends))
            if data[4*i:4*i+len(storage)] == linked:
                matches.append(base)
    base, = matches
    return jt, base, addends


def helper(size, raw, frames, read):
    # Resolve duplicate helper bodies through a separate enum visitor,
    # whose call site lies outside all three windows under comparison.
    peer = PEERS[size]
    row, = [r for r in json.loads(FIRST.read_bytes())["records"] if r["start"] == peer]
    code = read(peer, row["bytes"])
    require(digest(code) == row["target_body_sha256"] and frames[peer]["end"] == row["end"],
            "peer digest")
    field, = [r for r in row["relocations"] if r["kind"] == 4]
    o = field["offset"]
    require(code[o-1] == 0xe8 and field["addend"] == -4, "peer call")
    target = peer+o+4+struct.unpack_from("<i", code, o)[0]
    known, = [r for r in json.loads(VENDOR.read_bytes())["windows"] if r["start"] == target]
    require("15unknown_variant" in known["source_symbol"] and
            known["source_body_sha256"] == digest(raw) and frames[target]["end"] == target+size,
            "helper identity")
    normalized = bytearray(read(target, size))
    for reloc in known["relocations"]:
        pos = reloc["offset"]
        require(reloc["width"] == 4 and raw[pos:pos+4] == bytes(4), "helper rel32")
        normalized[pos:pos+4] = bytes(4)
    require(normalized == raw, "helper instructions")
    return target


def compare(deps):
    image = PARENT["ELF"].read_bytes()
    frames, sec, links = PARENT["index"](image)
    prior = runpy.run_path(str(ITEMS / "RE-001-node115-l1map-pairs/rebuild.py"))
    unwind = runpy.run_path(str(ITEMS / "RE-015-node115-constants-json-default-order/verify.py"))
    def read(va, length):
        return prior["read_va"](image, va, length)

    refs = {r["start"]: r for path in (FIRST, WAVE) for r in json.loads(path.read_bytes())["records"]
            if r["start"] in CASES}
    symbols, methods = {}, {}
    for path in deps.glob("name_visitor-*.o"):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] != 2 or not sym[2] or not sym[4]:
                continue
            if "15unknown_variant" in sym[0]:
                symbols[sym[0]] = obj.section(sym[2])
            if "AwsName" in sym[0] and "__FieldVisitor" in sym[0]:
                for start, (method, _) in CASES.items():
                    if method in sym[0] and sym[4] == refs[start]["bytes"]:
                        require(start not in methods, "ambiguous method")
                        methods[start] = obj, sym
    external = ITEMS / "RE-002-node115-thinlto-external-slots-link/bindings.json"
    bindings = json.loads(external.read_bytes())["bindings"]
    ro = sec[".rodata"]
    data = read(ro["address"], ro["size"])
    report = json.loads((HERE.parent / "names/records.json").read_bytes())
    require(report["sha256"] == digest(image), "name array target")
    raw_output, linked_output, records = bytearray(), bytearray(), []
    for start, (method, size) in CASES.items():
        obj, sym = methods[start]
        frame = frames[start]
        raw = obj.section(sym[2])
        require(not sym[3] and len(raw) == frame["end"]-start and
                digest(raw) == refs[start]["source_body_sha256"], "compiler body")
        jt, base, addends = jump_block(obj, sym, start, ro["address"], data)
        # Bind the copy whose first spelling is closest to the compiler jump block.
        array = min(NAMES["TABLES"], key=lambda a: abs(links[a]-base))
        require(array == 0x63F8788, "wrong array")
        fields = []
        for off, k, add, ref in obj.rels(sym[2]):
            if k == 2 and ref[2] == jt:
                dest = base
            elif k == 2:
                storage = obj.section(ref[2])
                names = []
                for p, op, shift, text in obj.rels(ref[2]):
                    require((p, op) == (16*len(names), 1), "name relocation")
                    length, = struct.unpack_from("<Q", storage, p+8)
                    index = text[3]+shift
                    names.append(obj.section(text[2])[index:index+length])
                require([n.decode() for n in names] == report["names"], "variant names")
                NAMES["table_entries"](array, storage, names, read, links)
                dest = array
            elif k == 4 and ref[0] in symbols:
                target = symbols[ref[0]]
                require(len(target) == size, "error type")
                dest = helper(size, target, frames, read)
            else:
                dest, = [va for kind, name, va in bindings if (k, ref[0]) == (kind, name)]
            fields.append([off, k, add, dest])
        linked = place(start, raw, fields)
        captured = read(start, len(raw))
        require(linked == captured, "raw code")
        profile = prior["profile"](image, frame, obj, sym, links)
        cfi = unwind["linked_unwind"](start, profile)
        records.append(dict(start=start, end=frame["end"], method=method, peer=PEERS[size],
                            offset=len(raw_output), table=base, addends=addends, fields=fields,
                            source_sha256=digest(raw), linked_sha256=digest(linked), unwind=cfi,
                            before=sum(a == b for a, b in zip(raw, linked))))
        raw_output.extend(raw)
        linked_output.extend(linked)
    return dict(sha256=digest(image), records=records), raw_output, linked_output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build_dir:
        report, raw, linked = compare(build(Path(build_dir)))
    for filename, data in [("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                           ("source.bin", raw), ("linked.bin", linked)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, digest(data))
    for row in report["records"]:
        print(hex(row["start"]), row["before"], "->", row["end"]-row["start"],
              "jump table", hex(row["table"]), "entries", len(row["addends"]))


if __name__ == "__main__":
    main()
