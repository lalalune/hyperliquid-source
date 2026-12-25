"""Static comparisons for RE-004 #3908. The linked executable is never run."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import packet_files  # noqa: E402
from fde_extents import eh_frame_records, sections  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
BUILD = ROOT / "work/assets-b-ticks"
# Linked disp32 fields. Integers are literal widths, @ denotes a direct call.
CALLER = {24: 16, 37: 16, 45: 16, 65: 8, 75: "round", 128: 8,
          142: 8, 162: 8, 195: 8}
# start, target extent, linked extent, operand binding (offset from function)
PLAN = {
    "perp_relative": (0x5a00e70, 321, 321, {**CALLER, 228: "@perp_divisor"}),
    "spot_relative": (0x5a00fc0, 321, 321, {**CALLER, 228: "@spot_divisor"}),
    "perp_divisor": (0x5a01110, 507, 507, {
        484: "location", 490: "unwrap", 497: "location", 503: "subtract"}),
    "spot_divisor": (0x5a01310, 672, 672, {
        16: "fixed_step", 633: "location", 639: "unwrap", 646: "location",
        655: "bounds", 662: "location", 668: "subtract"}),
    "round": (0x63efe40, 113, 113, {8: 16, 20: 16}),
}
HELPERS = {"fixed_step": (0x3d1a200, 180, "10fixed_step17h"),
           "unwrap": (0x1680c10, 25, "option13unwrap_failed"),
           "subtract": (0x1681e40, 25, "24panic_const_sub_overflow"),
           "bounds": (0x1680cbf, 61, "18panic_bounds_check")}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {s["name"]: s for s in sections(self.data)}
        self.pointers = {a: v for a, k, v in self.rela(".rela.dyn") if k == 8}

    def read(self, va, length, section=".text"):
        s = self.sections[section]
        i = va - s["address"]
        require(0 <= i and i + length <= s["size"], section)
        return self.data[s["offset"] + i:s["offset"] + i + length]

    def rela(self, section):
        s = self.sections[section]
        return struct.iter_unpack("<QQq", self.read(s["address"], s["size"], section))

    def location(self, va):
        size, line, col = struct.unpack("<QII", self.read(va + 8, 16, ".data.rel.ro"))
        name = self.read(self.pointers[va], size, ".rodata").decode()
        return dict(file=name, line=line, column=col)


def fields(name):
    return PLAN[name][3]


def destination(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def resolve(image, symbols):
    results = {}
    for name in PLAN:
        start, n = symbols[name]
        body = image.read(start, n)
        refs = []
        for offset, role in fields(name).items():
            address = destination(body, start, offset)
            ref = dict(offset=offset, role=role, address=address)
            if isinstance(role, int):
                ref["literal"] = image.read(address, role, ".rodata").hex()
            elif role == "location":
                ref["location"] = image.location(address)
            else:
                direct = role.startswith("@")
                actual = address if direct else image.pointers[address]
                expected, length = symbols[role.lstrip("@")]
                require(actual == expected, f"{name} {role} destination")
                ref.update(callee=actual, size=length, sha256=sha(image.read(actual, length)))
            refs.append(ref)
        results[name] = dict(start=start, length=n, sha256=sha(body), refs=refs)
    return results


def rebuild():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", version)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                    "--target-dir", BUILD, "--", "-C", "link-arg=-Wl,--emit-relocs"],
                   cwd=HERE, check=True)
    path = BUILD / "release/assets-ticks"
    image = Image(path)
    lines = subprocess.check_output(["readelf", "-Ws", path], text=True).splitlines()
    funcs = [s.split() for s in lines if " FUNC " in s]
    symbols = {}
    for name in (*PLAN, *HELPERS):
        needle = HELPERS[name][2] if name in HELPERS else name
        row, = (r for r in funcs if (r[-1] == "round" if name == "round" else needle in r[-1]))
        symbols[name] = (int(row[1], 16), int(row[2]))
    rels = list(image.rela(".rela.text"))
    linked = resolve(image, symbols)
    bodies = bytearray()
    for name, (_, _, size, _) in PLAN.items():
        start, n = symbols[name]
        require(n == size, f"{name} extent {n}")
        actual = {a - start: k & 0xffffffff for a, k, _ in rels if start <= a < start+n}
        expected = {off: (2 if isinstance(r, int) or r == "location" else
                          4 if r.startswith("@") else 9) for off, r in fields(name).items()}
        require(actual == expected, f"{name} relocations {actual}")
        linked[name]["relocations"] = [
            dict(offset=a-start, width=4, kind=k & 0xffffffff, addend=addend)
            for a, k, addend in rels if start <= a < start+n]
        bodies.extend(image.read(start, n))
    return bytes(bodies), linked


def compare(name, source, target, linked, node):
    _, nt, ns, _ = PLAN[name]
    require(len(source) == ns and len(target) == nt, "extent")
    for (off, role), a, b in zip(fields(name).items(), linked["refs"], node["refs"], strict=True):
        require((off, role) == (a["offset"], a["role"]), "field")
        require(destination(source, linked["start"], off) == a["address"], "displacement")
        if isinstance(role, int):
            require(a["literal"] == b["literal"], "literal")
    require(sha(source) == linked["sha256"], "source digest")
    require([r["offset"] for r in linked["relocations"]] == list(fields(name)), "relocations")
    diff = [i for i, (x, y) in enumerate(zip(source, target)) if x != y]
    allowed = {i for off in fields(name) for i in range(off, off + 4)}
    require(not set(diff) - allowed, "instruction mismatch")
    return dict(status="equal outside disp32", raw_equal=ns-len(diff), differences=diff)


def measure(bundle, linked):
    image = Image(NODE)
    require(sha(image.data) == SHA, "node digest")
    symbols = {k: v[:2] for k, v in {**PLAN, **HELPERS}.items()}
    _, frames = eh_frame_records(image.data)
    selected = {f["start"]: f for f in frames if f["start"] in {s[0] for s in symbols.values()}}
    for start, size in symbols.values():
        require(selected[start]["end"] == start + size, "FDE extent")
    node = resolve(image, symbols)
    require(len(bundle) == sum(row[2] for row in PLAN.values()), "bundle extent")
    pos = 0
    results = {}
    for name, (start, nt, ns, _) in PLAN.items():
        row = linked[name]
        for ref in row["refs"]:
            child = str(ref["role"]).lstrip("@")
            if child in PLAN:
                require((ref["callee"], ref["sha256"]) ==
                        (linked[child]["start"], linked[child]["sha256"]), "child binding")
        result = compare(name, bundle[pos:pos+ns], image.read(start, nt), row, node[name])
        results[name] = dict(bundle_offset=pos, fde=selected[start], **result)
        pos += ns
    return dict(target_sha256=SHA, identity=False, node=node, linked=linked, results=results)


def windows(records):
    rows = []
    path = str(HERE.relative_to(ROOT))
    for key in ("perp_divisor", "spot_divisor"):
        node = records["node"][key]
        source = records["linked"][key]
        rows.append(dict(
            id=f"assets-b-ticks-{node['start']:x}", component="assets", target="node115",
            label=f"{key} relative price tick, independent body only, Location and helper identity open",
            start=node["start"], end=node["start"] + node["length"],
            target_body_sha256=node["sha256"], evidence=path + "/records.json",
            boundary_basis="Complete #115 .eh_frame FDE and distinct linked ThinLTO STT_FUNC",
            source_kind="first-party clean-room rebuild",
            source=dict(path=path + "/bodies.bin", encoding="binary",
                        offset=records["results"][key]["bundle_offset"], length=source["length"],
                        body_sha256=source["sha256"]),
            relocations=dict(path=path + "/records.json", pointer=["linked", key, "relocations"])))
    return dict(schema_version=1, windows=rows)


def check(live=False):
    saved = json.loads((HERE / "records.json").read_text())
    bundle = (HERE / "bodies.bin").read_bytes()
    require(measure(bundle, saved["linked"]) == saved, "records mismatch")
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    shard = "research/byte-windows/assets-b-ticks.json"
    require(shard in index["shards"], "shard missing")
    rows = json.loads((ROOT / shard).read_text())
    # A later packet may have filled the relocation fields; packet_row() compares the rows below it with #115 again.
    rows["windows"] = [packet_files.packet_row(w, HERE.name) for w in rows["windows"]]
    require(rows == windows(saved), "window mismatch")
    for file in ("records.json", "bodies.bin"):
        path = HERE / file
        require(index["evidence_sha256"][str(path.relative_to(ROOT))] == sha(path.read_bytes()),
                "evidence pin mismatch")
    if live:
        # Re-resolve every field on the new link. Absolute addresses may vary.
        body, linked = rebuild()
        fresh = measure(body, linked)
        for name in PLAN:
            for x, y in zip(linked[name]["refs"], saved["linked"][name]["refs"], strict=True):
                require(x.get("location") == y.get("location"), "source Location")
        print("live", {n: r["status"] for n, r in fresh["results"].items()})
    print(HERE.name, SHA)
    for name, r in saved["results"].items():
        print(name, r["status"], r.get("raw_equal", "unaligned"), PLAN[name][1:3])
    print("Code comparisons only. Fixed-step implementation and panic Locations differ.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    check(parser.parse_args().rebuild)
