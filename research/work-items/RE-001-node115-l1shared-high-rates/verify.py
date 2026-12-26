"""Upper rate tuple formatters. Compare the pointee formatting code too."""
import importlib.util
import json
from pathlib import Path
import shutil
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

EXPECTED_OFFLINE_LOG_EXACT = ['+ python3 -B research/work-items/RE-001-node115-l1shared-high-rates/verify.py', 'RE-001-node115-l1shared-high-rates a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs probe.rs', 'two builds agree 1d2cb936ae746b60ca574a466ee818b897806bdeb1eb656c69e156b4bf11328b rejected 76', 'u64 PriorityRate rejected despite matching outer code, callee 421 vs 419', "0x50d8a20 PriorityRate {'bytes': 296, 'raw_equal_bytes': 266, 'relocation_bytes': 32, 'non_relocation_bytes': 264, 'equal_non_relocation_bytes': 264, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [38, 39, 40, 41, 85, 86, 87, 88, 113, 114, 115, 140, 141, 142, 143, 206, 207, 208, 209, 226, 227, 228, 251, 252, 253, 254, 274, 275, 276, 277], 'non_relocation_difference_offsets': []}", "0x51f5840 PriorityRate {'bytes': 293, 'raw_equal_bytes': 263, 'relocation_bytes': 32, 'non_relocation_bytes': 261, 'equal_non_relocation_bytes': 261, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [35, 36, 37, 38, 82, 83, 84, 85, 110, 111, 112, 137, 138, 139, 140, 203, 204, 205, 206, 223, 224, 225, 248, 249, 250, 251, 271, 272, 273, 274], 'non_relocation_difference_offsets': []}", "0x53d4ce0 Decibps {'bytes': 296, 'raw_equal_bytes': 266, 'relocation_bytes': 32, 'non_relocation_bytes': 264, 'equal_non_relocation_bytes': 264, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [38, 39, 40, 41, 85, 86, 87, 88, 113, 114, 115, 140, 141, 142, 143, 206, 207, 208, 209, 226, 227, 228, 251, 252, 253, 254, 274, 275, 276, 277], 'non_relocation_difference_offsets': []}", "0x5960b20 Decibps {'bytes': 293, 'raw_equal_bytes': 262, 'relocation_bytes': 32, 'non_relocation_bytes': 261, 'equal_non_relocation_bytes': 261, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [35, 36, 37, 38, 82, 83, 84, 85, 110, 111, 112, 113, 137, 138, 139, 140, 203, 204, 205, 223, 224, 225, 226, 248, 249, 250, 251, 271, 272, 273, 274], 'non_relocation_difference_offsets': []}", '+ python3 -B -O -m unittest -v tests/test_l1_shared_high_rates_115.py', 'test_registered_source_and_dispatch (tests.test_l1_shared_high_rates_115.RateFormatters.test_registered_source_and_dispatch) ... ok', 'test_width_and_length_controls (tests.test_l1_shared_high_rates_115.RateFormatters.test_width_and_length_controls) ... ok', '', '----------------------------------------------------------------------', 'Ran 2 tests in 0.567s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


COMMAND = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
           "-Coverflow-checks=yes", "-Clto=thin", "-Csave-temps",
           "-Clink-arg=-Wl,--emit-relocs", "probe.rs"]
SITES = {
    0x50d8a20: (296, "PriorityRate"), 0x51f5840: (293, "PriorityRate"),
    0x53d4ce0: (296, "Decibps"), 0x5960b20: (293, "Decibps"),
}
NUMBERS = {"PriorityRate": (0x5615840, 419), "Decibps": (0x5615db0, 421)}
PAD = [(0x1686bd0, 630, "write_str"), (0x1686b70, 95, "write_char"),
       (0x168aa10, 19, "write_fmt")]


LABELS = {0x50d8a20: 0x91c245, 0x51f5840: 0x91fda9, 0x53d4ce0: 0x925483, 0x5960b20: 0x93846d}


def resolve(image, pc, body, rows, name, number, methods, linked):
    require(len(rows) == 8, "field count")
    result = []
    for row, value in zip(rows, [name.encode(), b"(", number, b"(\n", methods, number, b",\n", b")"]):
        off = row["offset"]
        direct = isinstance(value, int)
        require(row["kind"] == (4 if direct else 2), "relocation kind")
        op = "e8" if direct else "488d05" if value == methods else "488d35"
        va = tag3.decode(body, pc, off, op)
        if linked:
            require(va == row["symbol_va"]+row["addend"]+4, "link expression")
        if direct:
            require(va == number, "different field formatter")
        elif value == methods:
            require(image.read(".data.rel.ro", va, 24) == struct.pack("<QQQ", 0, 24, 8), "header")
            require([image.relative[va+i] for i in [24, 32, 40]] == methods, "PadAdapter")
        else:
            require(body[off+4:off+9] == b"\xba"+struct.pack("<I", len(value)), "literal length")
            require(image.read(".rodata", va, len(value)) == value, "wrong literal")
        result.append(va)
    if not linked:
        # The pool contains consecutive '(' bytes. Content alone would
        # accept a one-byte shift of the single-character reference.
        require(result == [LABELS[pc], 0x46e7c4, number, 0x46e7c5, 0x64078f8,
                           number, 0x46e7c2, 0x46e84d], "redirected node operand")
    return result


def unlinked(directory, symbols):
    output = {}
    for path in directory.glob("probe.probe.*.rcgu.o"):
        data = path.read_bytes()
        parts = {s["name"]: data[s["offset"]:s["offset"]+s["size"]] for s in sections(data)}
        for pc, symbol in symbols.items():
            sec = ".text." + symbol
            if sec not in parts:
                continue
            rows = [dict(offset=o, width=4, kind=i & 0xffffffff, addend=a)
                    for o,i,a in struct.iter_unpack("<QQq", parts[".rela"+sec])]
            require(pc not in output, "duplicate object")
            output[pc] = (parts[sec], rows)
    return output


def witness(node, probe, a, b, size):
    left, right = probe.function(b, size), node.function(a, size)
    fields = probe.fields(b, size)
    result = compare(left, right, fields)
    require(result["relocation_qualified"], "endpoint mismatch")
    return dict(target=a, linked=b, target_sha256=digest(right), linked_sha256=digest(left),
                fields=fields, comparison=result)


def build(node):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/"probe"
        shutil.copyfile(HERE/"probe.rs", path.with_suffix(".rs"))
        subprocess.run(COMMAND, cwd=d, check=True)
        elf = tag3.Image(path)
        symbols = {int(a,16):sym for a,n,_,sym in
                   (line.split() for line in subprocess.check_output(["nm","-S",path], text=True)
                    .splitlines() if len(line.split()) == 4) if int(n,16) in (293,296)}
        objects = unlinked(Path(d), symbols)
    witnesses = {}
    methods = []
    for va, size, method in PAD:
        pc = elf.symbol("<core::fmt::builders::PadAdapter as core::fmt::Write>::"+method, size)
        witnesses[method] = witness(node, elf, va, pc, size)
        methods.append(pc)
    for name, (va, size) in NUMBERS.items():
        pc = elf.symbol("<&T as core::fmt::Debug>::fmt", size)
        witnesses[name] = witness(node, elf, va, pc, size)
    bodies = bytearray()
    records = []
    for start, (size, name) in SITES.items():
        # Both references demangle identically. Select by the string read from
        # the linked ELF, never by similarity to the target instruction bytes.
        pc, = [a for a,(body,rows) in objects.items() if len(body) == size and
               elf.read(".rodata", tag3.decode(elf.function(a,size), a, rows[0]["offset"],
                                                "488d35"), len(name)) == name.encode()]
        source, fields = objects[pc]
        linked, target = elf.function(pc, size), node.function(start, size)
        rel = elf.fields(pc, size)
        require([(x["offset"], x["kind"]) for x in fields] ==
                [(x["offset"], x["kind"]) for x in rel], "object fields")
        require(all(source[r["offset"]:r["offset"]+4] == bytes(4) for r in fields), "object bytes")
        require(compare(source, linked, fields)["relocation_qualified"], "link changed code")
        probe_refs = resolve(elf, pc, linked, rel, name, witnesses[name]["linked"], methods, True)
        refs = resolve(node, start, target, rel, name, NUMBERS[name][0], [a for a,_,_ in PAD], False)
        result = compare(source, target, fields)
        require(result["relocation_qualified"], "body mismatch")
        records.append(dict(start=start, end=start+size, name=name, source_offset=len(bodies),
                            source_body_sha256=digest(source), target_body_sha256=digest(target),
                            relocations=fields, comparison=result, target_refs=refs, symbol=symbols[pc],
                            linked_start=pc, linked_hex=linked.hex(), linked_refs=probe_refs,
                            linked_fields=rel))
        bodies.extend(source)
    return bytes(bodies), dict(target_sha256=tag3.SHA, records=records, witnesses=witnesses)


def controls(node, data):
    rejected = 0

    def reject(*args):
        nonlocal rejected
        try:
            resolve(node, *args, False)
        except ValueError:
            rejected += 1
        else:
            raise ValueError("mutation survived")

    methods = [a for a,_,_ in PAD]
    for r in data["records"]:
        pc, name = r["start"], r["name"]
        body = node.function(pc, r["end"]-pc)
        number = NUMBERS[name][0]
        rows = r["linked_fields"]
        for i, row in enumerate(rows):
            altered = bytearray(body)
            altered[row["offset"]] ^= 1
            reject(pc, altered, rows, name, number, methods)
            bad = [dict(x, kind=9) if i == j else x for j, x in enumerate(rows)]
            reject(pc, body, bad, name, number, methods)
        wrong, = [a for a,_ in NUMBERS.values() if a != number]
        reject(pc, body, rows, name, wrong, methods)
        reject(pc, body, rows, name, number, methods[::-1])
        reject(pc, body, rows, name+"Limit", number, methods)
    return rejected


def width_control(node):
    # A u64 version still reproduces the outer value body. It fails
    # because both calls format eight bytes at the pointee.
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/"probe"
        source = (HERE/"probe.rs").read_text()
        require(source.count("PriorityRate(u32)") == 1, "mutation source")
        path.with_suffix(".rs").write_text(source.replace("PriorityRate(u32)", "PriorityRate(u64)"))
        subprocess.run(COMMAND, cwd=d, check=True)
        elf = tag3.Image(path)
    pc = elf.symbol("<probe::PriorityRate as core::fmt::Debug>::fmt", 293)
    body = elf.function(pc, 293)
    rows = elf.fields(pc, 293)
    result = compare(body, node.function(0x51f5840, 293), rows)
    require(result["relocation_qualified"], "width control outer mismatch")
    wide = elf.symbol("<&T as core::fmt::Debug>::fmt", 421)
    for i in [2, 5]:
        require(tag3.decode(body, pc, rows[i]["offset"], "e8") == wide, "wrong control")
    require(elf.ends[wide]-wide != NUMBERS["PriorityRate"][1], "width mutation survived")
    return dict(linked=pc, linked_hex=body.hex(), fields=rows, comparison=result,
                mismatched_callee=wide, rejected_size=421, required_size=419)


if __name__ == "__main__":
    rust = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, tag3.SHA, rust)
    print(" ".join(COMMAND))
    node = tag3.Image(tag3.NODE, True)
    a, b = build(node), build(node)
    require(a == b, "two-build drift")
    bodies, data = a
    data["rejected"] = controls(node, data)
    data["width_control"] = width_control(node)
    print("two builds agree", digest(bodies), "rejected", data["rejected"])
    print("u64 PriorityRate rejected despite matching outer code, callee 421 vs 419")
    for r in data["records"]:
        print(hex(r["start"]), r["name"], r["comparison"])
    for filename, payload in [("records.json", (json.dumps(data, indent=2)+"\n").encode()),
                              ("bodies.bin", bodies)]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(payload)
        else:
            require(path.read_bytes() == payload, filename + " drift")
