"""Static proof of the upper nonce and NodeRole field and variant readers."""
from pathlib import Path
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "tag3", HERE.parent / "RE-001-node115-l1shared-high-tag3/verify.py")
tag3 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tag3)
from byte_progress import compare, digest, require
from elf_index import sections

# table, unknown_field, Display::fmt, custom
SITES = {
    0x469a280: (0x6492c78, 0x2f7fe00, 0x46dd7f0, 0x3046740),
    0x50ba930: (0x64a11b0, 0x47d2c90, 0x5616320, 0x4892290),
}
ROLES = [
    (35, 2, "488d0d", "table"), (49, 4, "e8", "error"),
]
ERROR = [
    (33, 2, "488d05", "display"), (45, 2, "488d35", "empty"),
    (72, 2, "488d05", "display"), (94, 9, "488b05", "one_of"),
    (106, 2, "488d35", "expected"), (119, 4, "e8", "custom"),
]
TEXT = {
    "empty": b"\x0funknown field `\xc0\x16`, there are no fields\0",
    "expected": b"\x0funknown field `\xc0\x0c`, expected \xc0\0",
}


def table_literal(image, va):
    size, = struct.unpack("<Q", image.read(".data.rel.ro", va+8, 8))
    require(size == 5, "invalid field length")
    ptr = image.relative[va]
    require(image.read(".rodata", ptr, size) == b"nonce", "wrong field")
    return ptr


def bindings(image, pc, body, rows, roles, expected, linked):
    require(len(rows) == len(roles), "field count")
    result = {}
    for row, (off, kind, op, name) in zip(rows, roles):
        require((row["offset"], row["kind"]) == (off, kind), "relocation kind or offset")
        va = tag3.decode(body, pc, off, op)
        if kind == 9:
            image.read(".got", va, 8)
            if not linked:
                slot = {"lossy":0x64df640, "free":0x64df4a0, "one_of":0x64dfee0}[name]
                require(va == slot, "wrong GOT slot")

            va = image.relative[va]
        if name == "resume":
            result["resume_slot"] = resume(image, va)
            if linked:
                require(row["symbol_va"] == 0 and row["addend"] == -4, "external PLT")
        elif linked:
            require(va == row["symbol_va"] + row["addend"] + 4, "link expression")
        if name in expected:
            require(va == expected[name], "unexpected " + name)
        if name in TEXT:
            require(image.read(".rodata", va, len(TEXT[name])) == TEXT[name], name)
        if name == "table":
            result["literal"] = table_literal(image, va)
        result[name] = va
    return result


def unlinked(target_dir, name, roles):
    objects = []
    for path in (target_dir/"release/deps").glob("nonce-*.nonce.*.rcgu.o"):
        data = path.read_bytes()
        secs = sections(data)
        parts = {s["name"]: data[s["offset"]:s["offset"]+s["size"]] for s in secs}
        if ".text." + name not in parts:
            continue
        rels = list(struct.iter_unpack("<QQq", parts[".rela.text." + name]))
        fields = [dict(offset=o, width=4, kind=i & 0xffffffff, addend=a) for o, i, a in rels]
        require(fields == [dict(offset=o, width=4, kind=k, addend=-4) for o,k,_,_ in roles],
                "unexpected object fields")
        body = parts[".text." + name]
        require(all(body[o:o+4] == bytes(4) for o,_,_,_ in roles), "object displacement")
        objects.append((body, fields))
    obj, = objects
    return obj


VARIANT = [
    (20, 2, "488d3d", "jump"), (124, 2, "660f740d", "suffix"),
    (132, 2, "660f7405", "prefix"), (192, 2, "4c8d05", "variants"),
    (214, 4, "e8", "error"),
]
VARIANT_ERROR = [
    (32, 2, "488d05", "display"), (44, 2, "488d3d", "no_variants"),
    (54, 4, "e8", "custom"), (86, 2, "488d05", "display"),
    (108, 9, "488b05", "one_of"), (120, 2, "488d3d", "expected_variant"),
    (130, 4, "e8", "custom"),
]
NAMES = (b"bridge-voter", b"reference-oracle-publisher", b"outcome-voter", b"visor")
TEXT.update(prefix=NAMES[1][:16], suffix=NAMES[1][10:],
            no_variants=b"\x11unknown variant `\xc0\x18`, there are no variants\0",
            expected_variant=b"\x11unknown variant `\xc0\x0c`, expected \xc0\0")
ROLE_PC = 0x57c3c90
ROLE_REFS = dict(jump=0x935158, suffix=0x456a90, prefix=0x452320, variants=0x64b09b8,
                 error=0x4effa40)


def check_dispatch(image, pc, refs):
    table = refs["variants"]
    for i, name in enumerate(NAMES):
        entry = table + 16*i
        length, = struct.unpack("<Q", image.read(".data.rel.ro", entry+8, 8))
        require(length == len(name), "variant length")
        require(image.read(".rodata", image.relative[entry], length) == name, "variant name")
    jump = refs["jump"]
    offsets = struct.unpack("<22i", image.read(".rodata", jump, 88))
    targets = [jump + x - pc for x in offsets]
    check_targets(targets)
    return targets


def check_targets(targets):
    arms = {5: 161, 12: 33, 13: 70, 26: 111}
    require(targets == [arms.get(length, 188) for length in range(5, 27)], "jump table")


RMP_BYTES = [
    (64, 9, "ff15", "lossy"), (81, 2, "488d0d", "table"), (100, 4, "e8", "error"),
    (142, 9, "ff15", "free"), (176, 9, "ff15", "free"), (184, 4, "e8", "resume"),
]
JSON_BYTES = [
    (63, 9, "ff15", "lossy"), (80, 2, "488d15", "table"), (93, 4, "e8", "error"),
    (116, 9, "ff15", "free"), (150, 9, "ff15", "free"), (158, 4, "e8", "resume"),
]
GROUPS = {"nonce_str": (58, ROLES), "role": (234, VARIANT),
          "nonce_bytes": (188, RMP_BYTES), "json_nonce": (162, JSON_BYTES)}


def resume(image, va):
    jump = image.read(".plt", va, 6)
    slot = tag3.decode(jump, va, 2, "ff25")
    info, = [info for addr, info, a in image.rela(".rela.plt") if addr == slot and a == 0]
    require(info & 0xffffffff == 7, "JUMP_SLOT")
    index, = struct.unpack_from("<I", image.table(".dynsym"), (info >> 32)*24)
    name = image.table(".dynstr")[index:].split(b"\0", 1)[0]
    require(name == b"_Unwind_Resume", "unwind endpoint")
    return slot


def allocator(probe, node):
    # Witness only. The relaxed TLS load is already a mov-immediate in both ELFs.
    a = probe.symbol("_rjem_sdallocx", 165)
    b = 0x635de30
    left, right = probe.function(a, 165), node.function(b, 165)
    fields = probe.fields(a, 165)
    require([(r["offset"], r["kind"]) for r in fields] ==
            [(36, 42), (47, 22), (58, 42), (161, 4)], "sdallocx fields")
    differences = [i for i in range(165) if left[i] != right[i]]
    mask = {r["offset"]+i for r in fields for i in range(4)}
    require(set(differences) <= mask, "sdallocx code")
    for row, op, dest in zip(fields, ["488d0d", None, "4c8d15", "e9"],
                             [0x67277c0, None, 0x6727a00, 0x635c6d0]):
        off = row["offset"]
        if op:
            require(tag3.decode(left, a, off, op) == row["symbol_va"]+row["addend"]+4,
                    "sdallocx link")
            require(tag3.decode(right, b, off, op) == dest, "sdallocx node")
        else:
            require(left[44:47] == right[44:47] == bytes.fromhex("49c7c0"), "TLS mov")
            require(struct.unpack_from("<i", right, off)[0] == -0x10a8, "node TLS")
    return dict(linked=a, target=b, linked_sha256=digest(left), target_sha256=digest(right),
                raw_differences=differences, fields=fields,
                tls_immediates=[struct.unpack_from("<i", x, 47)[0] for x in (left, right)])


def inspect(node, probe, out, name):
    size, roles = GROUPS[name]
    variant = name == "role"
    byte_reader = name in ("json_nonce", "nonce_bytes")
    if variant:
        error, error_size, error_roles = "unknown_variant", 139, VARIANT_ERROR
        error_type, custom_size = "serde_json::error::Error", 134
        sites = {ROLE_PC: (ROLE_REFS, dict(display=0x5616320, custom=0x4fb3e30,
                                           no_variants=0x43fdff, expected_variant=0x4365be))}
    elif name == "json_nonce":
        error, error_size = "unknown_field", 139
        error_roles = [(off, kind, op, {"no_variants":"empty", "expected_variant":"expected"}.get(k, k))
                       for off, kind, op, k in VARIANT_ERROR]
        error_type, custom_size = "serde_json::error::Error", 134
        sites = {0x469a0e0: (dict(table=0x6492c78, error=0x45a8ef0),
                             dict(display=0x46dd7f0, custom=0x46f32c0, empty=0x444c91, expected=0x443106))}
    else:
        error, error_size, error_roles = "unknown_field", 132, ERROR
        error_type, custom_size = "rmp_serde::decode::Error", 154
        sites = {va: (dict(table=table, error=err),
                      dict(display=fmt, custom=custom, empty=0x444c91, expected=0x443106))
                 for va, (table, err, fmt, custom) in SITES.items()}

        if byte_reader:
            sites = {0x469a190: sites[0x469a280], 0x50ba870: sites[0x50ba930]}

    source, fields = unlinked(out, name, roles)
    pc = probe.symbol(name, size)
    linked = probe.function(pc, size)
    rel = probe.fields(pc, size)
    err = probe.symbol("serde_core::de::Error::" + error, error_size)
    destinations = dict(error=err)
    if byte_reader:
        destinations.update(free=probe.symbol("_rjem_sdallocx", 165),
                            lossy=probe.symbol("<alloc::string::String>::from_utf8_lossy", 565))
    linked_refs = bindings(probe, pc, linked, rel, roles, destinations, True)
    require(compare(source, linked, fields)["relocation_qualified"], "object/link mismatch")
    error_body = probe.function(err, error_size)
    error_rel = probe.fields(err, error_size)
    one = probe.symbol("<serde_core::de::OneOf as core::fmt::Display>::fmt", 393)
    custom = probe.symbol(f"<{error_type} as serde_core::de::Error>::custom", custom_size)
    error_refs = bindings(probe, err, error_body, error_rel, error_roles,
                          {"one_of":one, "custom":custom}, True)
    records = []
    for va, (expected, endpoints) in sites.items():
        target = node.function(va, size)
        if byte_reader:
            expected.update(lossy=0x141ca00, free=0x635de30, resume=0x63f0a50)
        refs = bindings(node, va, target, rel, roles, expected, False)
        result = compare(source, target, fields)
        require(result["relocation_qualified"], "visitor mismatch")
        if variant:
            refs["dispatch"] = check_dispatch(node, va, refs)
            require(check_dispatch(probe, pc, linked_refs) == refs["dispatch"], "dispatch mismatch")
        target_err = refs["error"]
        endpoint = node.function(target_err, error_size)
        calls = bindings(node, target_err, endpoint, error_rel, error_roles,
                         dict(endpoints, one_of=0x5c4f1a0), False)
        witnesses = {}
        helpers = [
            ("error", err, target_err, error_size),
            ("display", error_refs["display"], calls["display"], 19),
            ("custom", custom, calls["custom"], custom_size),
            ("one_of", one, calls["one_of"], 393),
        ]
        if byte_reader:
            helpers.append(("lossy", linked_refs["lossy"], refs["lossy"], 565))
        for role, a, b, length in helpers:
            left, right = probe.function(a, length), node.function(b, length)
            masks = probe.fields(a, length)
            witness = compare(left, right, masks)
            require(witness["relocation_qualified"], role)
            witnesses[role] = dict(linked_sha256=digest(left), target_sha256=digest(right),
                                    comparison=witness, masks=masks)
        records.append(dict(start=va, end=va+size, target_body_sha256=digest(target),
                            target_refs=refs, error_refs=calls, witnesses=witnesses,
                            comparison=result))
    return source, dict(symbol=name, source_body_sha256=digest(source),
                        relocations=fields, linked_start=pc, linked_hex=linked.hex(),
                        linked_relocations=rel, linked_refs=linked_refs,
                        linked_error_refs=error_refs, records=records)


def controls(node, data):
    rejected = 0

    def reject(function, *args):
        nonlocal rejected
        try:
            function(*args)
        except ValueError:
            rejected += 1
        else:
            raise ValueError("mutation survived")

    for group in data["groups"]:
        rows = group["linked_relocations"]
        _, roles = GROUPS[group["symbol"]]
        for r in group["records"]:
            pc = r["start"]
            target = node.function(pc, r["end"]-pc)
            for offset, _, _, _ in roles:
                mutated = bytearray(target)
                mutated[offset] ^= 1
                wrong = [dict(x, kind=4 if x["kind"] == 9 else 9) if x["offset"] == offset else x for x in rows]
                for body, fields in [(mutated, rows), (target, wrong)]:
                    reject(bindings, node, pc, body, fields, roles, r["target_refs"], False)
            other = 0x2f7fe00 if pc == ROLE_PC else 0x4effa40
            reject(bindings, node, pc, target, rows, roles, dict(r["target_refs"], error=other), False)
            if pc == ROLE_PC:
                for i in range(22):
                    targets = list(r["target_refs"]["dispatch"])
                    targets[i] += 1
                    reject(check_targets, targets)
    return rejected


def build(node, command):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)/"out"
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=str(out),
                   CARGO_BUILD_JOBS="6")
        subprocess.run(command, cwd=HERE / "probe", env=env, check=True)
        probe = tag3.Image(out/"release/nonce")
        results = [inspect(node, probe, out, name) for name in GROUPS]
        free = allocator(probe, node)
    bodies = bytearray()
    groups = []
    for source, group in results:
        group["source_offset"] = len(bodies)
        bodies.extend(source)
        groups.append(group)
    return bytes(bodies), dict(target_sha256=tag3.SHA, groups=groups, allocator=free)


EXPECTED_OFFLINE_LOG_EXACT = ['+ python3 -B research/work-items/RE-001-node115-l1shared-high-readers/verify.py', 'RE-001-node115-l1shared-high-readers a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', 'cd probe && cargo +1.95.0 rustc --bin nonce --release --offline --locked -- -Csave-temps -Clink-arg=-Wl,--emit-relocs', 'build 1 6eedf7a6577af7c9b2e6bb602553ed7bc44b573080fadb29aca8e3032efc26c5', 'build 2 6eedf7a6577af7c9b2e6bb602553ed7bc44b573080fadb29aca8e3032efc26c5', "0x469a280 {'bytes': 58, 'raw_equal_bytes': 50, 'relocation_bytes': 8, 'non_relocation_bytes': 50, 'equal_non_relocation_bytes': 50, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [35, 36, 37, 38, 49, 50, 51, 52], 'non_relocation_difference_offsets': []} {'literal': 8233938, 'table': 105458808, 'error': 49806848}", "0x50ba930 {'bytes': 58, 'raw_equal_bytes': 50, 'relocation_bytes': 8, 'non_relocation_bytes': 50, 'equal_non_relocation_bytes': 50, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [35, 36, 37, 38, 49, 50, 51, 52], 'non_relocation_difference_offsets': []} {'literal': 9549537, 'table': 105517488, 'error': 75312272}", "0x57c3c90 {'bytes': 234, 'raw_equal_bytes': 215, 'relocation_bytes': 20, 'non_relocation_bytes': 214, 'equal_non_relocation_bytes': 214, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [20, 21, 22, 23, 124, 125, 126, 127, 132, 133, 134, 135, 192, 193, 194, 214, 215, 216, 217], 'non_relocation_difference_offsets': []} {'jump': 9654616, 'suffix': 4549264, 'prefix': 4530976, 'variants': 105580984, 'error': 82836032, 'dispatch': [161, 188, 188, 188, 188, 188, 188, 33, 70, 188, 188, 188, 188, 188, 188, 188, 188, 188, 188, 188, 188, 111]}", "0x469a190 {'bytes': 188, 'raw_equal_bytes': 164, 'relocation_bytes': 24, 'non_relocation_bytes': 164, 'equal_non_relocation_bytes': 164, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [64, 65, 66, 67, 81, 82, 83, 84, 100, 101, 102, 103, 142, 143, 144, 145, 176, 177, 178, 179, 184, 185, 186, 187], 'non_relocation_difference_offsets': []} {'lossy': 21088768, 'literal': 8233938, 'table': 105458808, 'error': 49806848, 'free': 104193584, 'resume_slot': 105832824, 'resume': 104794704}", "0x50ba870 {'bytes': 188, 'raw_equal_bytes': 164, 'relocation_bytes': 24, 'non_relocation_bytes': 164, 'equal_non_relocation_bytes': 164, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [64, 65, 66, 67, 81, 82, 83, 84, 100, 101, 102, 103, 142, 143, 144, 145, 176, 177, 178, 179, 184, 185, 186, 187], 'non_relocation_difference_offsets': []} {'lossy': 21088768, 'literal': 9549537, 'table': 105517488, 'error': 75312272, 'free': 104193584, 'resume_slot': 105832824, 'resume': 104794704}", "0x469a0e0 {'bytes': 162, 'raw_equal_bytes': 138, 'relocation_bytes': 24, 'non_relocation_bytes': 138, 'equal_non_relocation_bytes': 138, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [63, 64, 65, 66, 80, 81, 82, 83, 93, 94, 95, 96, 116, 117, 118, 119, 150, 151, 152, 153, 158, 159, 160, 161], 'non_relocation_difference_offsets': []} {'lossy': 21088768, 'literal': 8233938, 'table': 105458808, 'error': 73043696, 'free': 104193584, 'resume_slot': 105832824, 'resume': 104794704}", 'rejected mutations 82', '+ python3 -B -O -m unittest -v tests/test_l1_shared_high_readers_115.py', 'test_cleanup_endpoints (tests.test_l1_shared_high_readers_115.StringVisitors.test_cleanup_endpoints) ... ok', 'test_rejects_misdirection (tests.test_l1_shared_high_readers_115.StringVisitors.test_rejects_misdirection) ... ok', 'test_tables_and_errors (tests.test_l1_shared_high_readers_115.StringVisitors.test_tables_and_errors) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 0.552s', '', 'OK', 'cd probe && cargo +1.95.0 test --offline --locked (empty CARGO_HOME)', 'running 2 tests', 'test variant_tags ... ok', 'test tests::exact_key ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    rust = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, tag3.SHA, rust)
    node = tag3.Image(tag3.NODE, True)
    command = ["cargo", "+1.95.0", "rustc", "--bin", "nonce", "--release", "--offline",
               "--locked", "--", "-Csave-temps", "-Clink-arg=-Wl,--emit-relocs"]
    print("cd probe &&", " ".join(command))
    builds = []
    for i in range(2):
        builds.append(build(node, command))
        print("build", i+1, digest(builds[-1][0]), flush=True)
    require(builds[0] == builds[1], "two builds differ")
    source, record = builds[0]
    record["negative_controls"] = controls(node, record)
    for group in record["groups"]:
        for r in group["records"]:
            print(hex(r["start"]), r["comparison"], r["target_refs"])
    print("rejected mutations", record["negative_controls"])
    for name, data in [("bodies.bin", source), ("records.json", (json.dumps(record, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " drift")


if __name__ == "__main__":
    main()
