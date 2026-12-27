"""Static comparison for the tag-3 extended set. Neither linked ELF is run."""
import json
import os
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

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x46e7ec0, 277
EXTRA = bytes.fromhex("66be52ec79f829cc88e5778a255e2cb9492798fd")
# Displacement offset, opcode including ModRM, #115 VA, role.
SITES = [
    (10, "8b05", 0x64fdb48, "state"),
    (21, "48833d", 0x64fdb40, "length"),
    (31, "488b35", 0x64fdb30, "root"),
    (47, "488b15", 0x64fdb38, "height"),
    (57, "e8", 0x391c6a0, "clone"),
    (76, "488d05", 0x64fdb30, "root"),
    (98, "488d3d", 0x64fdb48, "state"),
    (105, "488d0d", 0x6493680, "vtable"),
    (112, "4c8d05", 0x64936a8, "once_location"),
    (128, "ff15", 0x64df9f0, "once"),
    (135, "48833d", 0x64fdb40, "length"),
    (225, "0f1005", 0x7db8d2, "extra"),
    (251, "e8", 0x451de70, "collect"),
    (267, "488d3d", 0x646f278, "map_location"),
    (273, "ff15", 0x64df830, "unwrap"),
]
# Validate each direct and indirect endpoint over its complete body without
# registering the endpoints or treating their own outgoing edges as closed.
ENDPOINTS = {
    "clone": (0x391c6a0, 968, "BTreeMap<K,V,A> as core::clone::Clone>::clone::clone_subtree"),
    "collect": (0x451de70, 437, "BTreeSet<T> as core::iter::traits::collect::FromIterator<T>>::from_iter"),
    "once": (0x5c87d50, 540, "std::sys::sync::once::futex::Once>::call"),
    "unwrap": (0x1680c10, 25, "core::option::unwrap_failed"),
    "call_once": (0x46e7e30, 78, "FnOnce::call_once{{vtable.shim}}"),
    "call_mut": (0x46dc4d0, 78, "Once::call_once_force::{{closure}}"),
    "base_init": (0x46e83c0, 968, "tag3::sets::set2"),
}


class Image:
    def __init__(self, path, target=False):
        self.data = path.read_bytes()
        if target:
            require(digest(self.data) == SHA, "wrong target")
        self.sections = {s["name"]: s for s in sections(self.data)}
        self.relative = {a: v for a, info, v in self.rela(".rela.dyn") if info == 8}
        frames = subprocess.check_output(["readelf", "-wf", path])
        self.ends = {int(a, 16): int(b, 16) for a, b in
                     re.findall(rb" FDE .*? pc=([a-f0-9]+)\.\.([a-f0-9]+)", frames)}
        if not target:
            self.text_rela = list(self.rela(".rela.text"))
            self.syms = list(struct.iter_unpack("<IBBHQQ", self.table(".symtab")))
            lines = subprocess.check_output(["nm", "-CS", path], text=True)
            self.names = [l.split(maxsplit=3) for l in lines.splitlines() if len(l.split()) >= 4
                          and re.match("^[0-9a-f]+ ", l)]

    def symbol(self, suffix, size):
        found = [int(a, 16) for a, n, _, name in self.names
                 if name.endswith(suffix) and int(n, 16) == size]
        require(len(found) == 1, f"missing or ambiguous {suffix}")
        return found[0]

    def table(self, name):
        s = self.sections[name]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def rela(self, name):
        return struct.iter_unpack("<QQq", self.table(name))

    def read(self, section, va, length):
        s = self.sections[section]
        delta = va - s["address"]
        require(0 <= delta <= s["size"] - length, f"{va:#x} outside {section}")
        pos = s["offset"] + delta
        return self.data[pos:pos + length]

    def function(self, start, length):
        require(self.ends.get(start) == start + length, f"FDE at {start:#x}")
        return self.read(".text", start, length)

    def fields(self, start, length):
        return [dict(offset=a-start, kind=i & 0xffffffff, addend=v,
                     symbol_va=self.syms[i >> 32][4])
                for a, i, v in self.text_rela if start <= a < start + length]

    def location(self, va):
        length, line, col = struct.unpack("<QII", self.read(".data.rel.ro", va+8, 16))
        return [self.read(".rodata", self.relative[va], length).decode(), line, col]


def decode(body, start, off, op):
    prefix = bytes.fromhex(op)
    require(body[off-len(prefix):off] == prefix, f"opcode at +{off:#x}")
    # cmp [rip+disp32],imm8 counts its trailing immediate in RIP.
    return start + off + 4 + (op == "48833d") + struct.unpack_from("<i", body, off)[0]


def check_fields(source, target, pc, fields, destinations):
    require([r["offset"] for r in fields] == [s[0] for s in SITES], "relocation set")
    for row, (off, op, va, name) in zip(fields, SITES):
        kind = {"e8": 4, "ff15": 9}.get(op, 2)
        require(row["kind"] == kind, f"kind at {off}")
        require(decode(target, START, off, op) == va, f"node {name}")
        require(decode(source, pc, off, op) == destinations[name], f"probe {name}")
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    return result


def inspect(node, probe):
    pc = probe.symbol("tag3::expanded", SIZE)
    src, dst = probe.function(pc, SIZE), node.function(START, SIZE)
    fields = probe.fields(pc, SIZE)
    base = probe.symbol("tag3::BASE", 32)
    wrapper = probe.symbol("tag3::WRAPPER", 32)
    helpers = {}
    for name, (va, size, symbol) in ENDPOINTS.items():
        addr = probe.symbol(symbol, size)
        a, b = probe.function(addr, size), node.function(va, size)
        masks = probe.fields(addr, size)
        result = compare(a, b, masks)
        require(result["relocation_qualified"], f"{name}: {result}")
        helpers[name] = dict(target=va, probe=addr, size=size, symbol=symbol,
                             target_sha256=digest(b), probe_sha256=digest(a),
                             relocation_offsets=[r["offset"] for r in masks],
                             non_relocation_bytes=result["non_relocation_bytes"])

    # Check linked bytes against ELF S+A-P, following GOT slots for type 9.
    dest = dict(root=base, height=base+8, length=base+16, state=base+24)
    for row, (off, op, va, name) in zip(fields, SITES):
        address = decode(src, pc, off, op)
        linked = address
        if op == "ff15":
            for image, slot in [(probe, address), (node, va)]:
                image.read(".got", slot, 8)
            linked = probe.relative[address]
            require(node.relative[va] == helpers[name]["target"], "node GOT")
        if op in ("ff15", "e8"):
            require(linked == helpers[name]["probe"], "callee " + name)
        require(linked == row["symbol_va"] + row["addend"] + 4 + (op == "48833d"),
                "ELF relocation expression")
        dest.setdefault(name, address)
        row.update(role=name, target_va=va, probe_va=address)
    result = check_fields(src, dst, pc, fields, dest)
    locations = {}
    for name in ("once_location", "map_location"):
        target_va = next(s[2] for s in SITES if s[3] == name)
        locations[name] = node.location(target_va)
        require(probe.location(dest[name]) == locations[name], name)
    for img, key, code, table, cell, outer, side, entry in [
        (node, 0x7db8d2, dst, 0x6493680, 0x64fdb30, 0x64fdb90, "target", START),
        (probe, dest["extra"], src, dest["vtable"], base, wrapper, "probe", pc),
    ]:
        require(img.read(".rodata", key, 16) + code[238:242] == EXTRA, "extra key")
        require(img.read(".data.rel.ro", table, 24) == struct.pack("<QQQ", 0, 8, 8), "vtable")
        for delta, name in [(24, "call_once"), (32, "call_mut")]:
            require(img.relative[table+delta] == helpers[name][side], name)
        for ptr, init in [(cell, helpers["base_init"][side]), (outer, entry)]:
            require(img.relative[ptr] == init and img.read(".data", ptr+8, 24)
                    == struct.pack("<QQQ", 0, 0, 3), "LazyLock initializer")
    return src, dict(target_sha256=SHA, target_start=START, probe_start=pc,
                     target_body_sha256=digest(dst), probe_body_sha256=digest(src),
                     fields=fields, comparison=result, endpoints=helpers,
                     locations=locations, extra=EXTRA.hex())


def controls(source, target, record):
    rows = record["fields"]
    expected = {r["role"]: r["probe_va"] for r in rows}

    def reject(s, t, fields):
        try:
            check_fields(s, t, record["probe_start"], fields, expected)
        except ValueError:
            return
        raise ValueError("mutation survived")

    def flipped(data, index):
        out = bytearray(data)
        out[index] ^= 1
        return bytes(out)

    reject(source, target, rows[:-1])
    reject(source, target[1:], rows)
    reject(flipped(source, 238), target, rows)
    for i, row in enumerate(rows):
        reject(flipped(source, row["offset"]), target, rows)
        reject(source, flipped(target, row["offset"]), rows)
        changed = rows.copy()
        changed[i] = dict(row, kind=4 if row["kind"] == 2 else 2)
        reject(source, target, changed)
    return 3 + 3 * len(rows)


EXPECTED_OFFLINE_LOG_EXACT = ['python3 -B research/work-items/RE-001-node115-l1shared-high-tag3/verify.py', 'RE-001-node115-l1shared-high-tag3 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', 'cd probe && cargo +1.95.0 rustc --bin tag3 --release --offline --locked -- -Clink-arg=-Wl,--emit-relocs', 'build 1 raw body 9bbbf6fd9841726d7cb3527fb29a8e6951685aeea65ac3d5c4b044ad5f627324', 'build 2 raw body 9bbbf6fd9841726d7cb3527fb29a8e6951685aeea65ac3d5c4b044ad5f627324', "{'bytes': 277, 'raw_equal_bytes': 218, 'relocation_bytes': 60, 'non_relocation_bytes': 217, 'equal_non_relocation_bytes': 217, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [10, 11, 12, 13, 21, 22, 23, 24, 31, 32, 33, 34, 47, 48, 49, 50, 57, 58, 59, 76, 77, 78, 79, 98, 99, 100, 101, 105, 106, 107, 108, 112, 113, 114, 115, 128, 129, 130, 131, 135, 136, 137, 138, 225, 226, 227, 228, 251, 252, 253, 254, 267, 268, 269, 270, 273, 274, 275, 276], 'non_relocation_difference_offsets': []}", 'rejected mutations 48', 'warning: unexpected `cfg` condition value: `mipsel`', 'warning: unexpected `cfg` condition value: `powerpc64le`', 'python3 -B -O -m unittest -v tests/test_l1_shared_high_tag3_115.py', 'test_complete_initializer (tests.test_l1_shared_high_tag3_115.Tag3Test.test_complete_initializer) ... ok', 'test_endpoint_bindings (tests.test_l1_shared_high_tag3_115.Tag3Test.test_endpoint_bindings) ... ok', 'test_negative_controls (tests.test_l1_shared_high_tag3_115.Tag3Test.test_negative_controls) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 0.565s', '', 'OK', 'cd research/work-items/RE-001-node115-l1shared-high-tag3/probe && cargo test --offline --locked (empty CARGO_HOME)', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', 'test extends_only_the_clone ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, SHA, rust)
    node = Image(NODE, True)
    command = ["cargo", "+1.95.0", "rustc", "--bin", "tag3", "--release", "--offline",
               "--locked", "--", "-Clink-arg=-Wl,--emit-relocs"]
    print("cd probe &&", " ".join(command))
    builds = []
    for i in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/out",
                       CARGO_BUILD_JOBS="6")
            subprocess.run(command, cwd=HERE / "probe", env=env, check=True)
            builds.append(inspect(node, Image(Path(tmp) / "out/release/tag3")))
            print("build", i+1, "raw body", digest(builds[-1][0]), flush=True)
    require(builds[0] == builds[1], "two builds differ")
    source, record = builds[0]
    record["negative_controls"] = controls(source, node.function(START, SIZE), record)
    print(record["comparison"])
    print("rejected mutations", record["negative_controls"])
    for name, data in [("body.bin", source), ("records.json", (json.dumps(record, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " drift")


if __name__ == "__main__":
    main()
