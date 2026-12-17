"""Recompile the three Bridge2 state serializers. Only ELF RELA fields are masked."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["--emit=obj", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1"]
CALLS = "map array key eth key pairs key dvp key dvpd key dvs lfd ws wv wd vs vv balance pruned oaw role".split()
# Observed destinations in instruction order, not independent placement predictions.
CASES = [
    (0x44d2370, 1066, "", [
        0x3d4f6d0, 0x3d50270, 0x41c6110, 0x3685970, 0x41c6110, 0x41682a0,
        0x41c6110, 0x413b940, 0x41c6110, 0x4199450, 0x41c6110, 0x3c6f090,
        0x44f9a70, 0x44fb690, 0x44f7b50, 0x44f7d10, 0x44f78f0, 0x44f85b0,
        0x44fb970, 0x44f6710, 0x44fb6f0, 0x44f9bd0]),
    (0x5afb950, 1076, "direct-float", [
        0x57ce100, 0x57ceba0, 0x57cf860, 0x53730f0, 0x57cf860, 0x52bee20,
        0x57cf860, 0x5281fd0, 0x57cf860, 0x4e380c0, 0x57cf860, 0x4da96b0,
        0x5b68680, 0x5b6b190, 0x5b68d80, 0x5b684f0, 0x5b68ec0, 0x5b69340,
        0x5b692b0, 0x5b6b0f0, 0x5b6bdb0, 0x5b6aa70]),
    (0x291e600, 1088, "general-pruned", [
        0x25e7670, 0x25e7940, 0x25e8750, 0x28a9370, 0x25e8750, 0x222f910,
        0x25e8750, 0x21fe290, 0x25e8750, 0x25e85a0, 0x25e8750, 0x2d571d0,
        0x2940b60, 0x293e660, 0x2940ff0, 0x293ece0, 0x293e600, 0x293d430, 0x2941050,
        0x2940900, 0x293fa60, 0x293dae0]),
]


def compile_state(tmp, size, feature):
    vendor = ROOT / "src/node-runtime/vendor"
    args = ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
            "--config", f'source.vendored.directory="{vendor}"', "rustc", "--release",
            "--offline", "--locked", "--manifest-path", HERE / "Cargo.toml",
            "--target-dir", tmp, "--lib"]
    if feature:
        args += ["--features", feature]
    directory = tmp / "release/deps"
    existing = set(directory.glob("bridge_state_fields-*.o"))
    subprocess.run([*args, "--", *FLAGS], cwd=ROOT, check=True)
    obj, = set(directory.glob("bridge_state_fields-*.o")) - existing
    data = obj.read_bytes()
    secs = sections(data)
    tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
    symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
    name = ".text.state"
    idx, = [i for i, s in enumerate(secs) if s["name"] == name]
    body = tables[name]
    require(len(body) == size and any(info & 15 == 2 and sec == idx and pos == 0
            and length == size for _, info, _, sec, pos, length in symbols), "state symbol extent")
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", tables[".rela" + name]):
        _, _, _, section, pos, _ = symbols[info >> 32]
        dest = secs[section]["name"]
        kind = info & 0xffffffff
        if kind == 2 and dest.startswith(".rodata."):
            role = tables[dest].decode("ascii")
            require(body[off-3:off] in (b"\x48\x8d\x35", b"\x48\x8d\x15"), "key LEA")
        elif kind == 4 and dest.startswith(".text."):
            role = re.search(r"([a-z]+)17h[0-9a-f]+E$", dest).group(1)
            require(body[off-1] == 0xe8, "direct call")
        else:
            raise ValueError(dest)
        require(pos == 0 and add == -4 and body[off:off+4] == bytes(4), "RELA input")
        rows.append(dict(offset=off, width=4, kind=kind, addend=add, role=role))
    keys = "eth_id_to_deposit_votes finished_deposits_data dvp dvpd dvs bal".split()
    if feature == "general-pruned":
        keys.append("last_pruned_deposit_block_number")
    require([r["role"] for r in rows if r["kind"] == 2] == keys + ["oaw"], "literal order")
    require([r["role"] for r in rows if r["kind"] == 4] == CALLS, "call order")
    return body, rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def read(va, size, section=".text"):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - size, "section extent")
        start = sec["offset"] + delta
        return image[start:start+size]

    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), records=[])
    objects = bytearray()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for start, size, feature, calls in CASES:
            require(bounds[start] == start + size, "FDE extent")
            body, rows = compile_state(Path(tmp), size, feature)
            target = read(start, size)
            result = compare(body, target, rows)
            require(result["relocation_qualified"] and not result["raw_equal"], "code comparison")
            observed = []
            for i, row in enumerate(rows):
                off = row["offset"]
                dest = start + off + 4 + struct.unpack_from("<i", target, off)[0]
                if row["kind"] == 4:
                    require(dest in bounds, "callee boundary")
                    observed.append(dest)
                else:
                    key = row["role"].encode()
                    require(read(dest, len(key), ".rodata") == key, "literal contents")
                row["observed_destination"] = dest
                require(not compare(body, target, rows[:i]+rows[i+1:])["relocation_qualified"],
                        "missing relocation undetected")
            require(observed == calls, "call destination drift")
            flips = [0x1f, 0x2d, 0x77, 0xad, 0xd2, 0x19a, 0x1c4, size-1]
            for off in flips:
                bad = bytearray(body)
                bad[off] ^= 1
                require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")
            report["records"].append(dict(
                start=start, end=start+size, feature=feature, source_offset=len(objects),
                source_body_sha256=digest(body), target_sha256=digest(target), relocations=rows,
                comparison=result, omissions_rejected=len(rows), flips_rejected=flips))
            objects.extend(body)
    for path, data in [(HERE / "bodies.bin", objects),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    print(SHA, "3/3 qualified, 2878/2878 non-relocation bytes, 88 omissions and 24 flips rejected")


if __name__ == "__main__":
    main()
