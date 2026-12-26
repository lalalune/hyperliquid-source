"""Static Float tuple and f64 conversion dispatch checks for node #115."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


EXPECTED_OFFLINE_EXACT = ['+ python3 -B research/work-items/RE-001-node115-l1shared-high-float/verify.py', 'RE-001-node115-l1shared-high-float a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs probe.rs', 'two builds agree d9e59e60d0c89a382badd67e39f5025bbe33d69bcc2e189915b6fd4206e922f5 rejected 28', "0x44db400 {'bytes': 296, 'raw_equal_bytes': 266, 'relocation_bytes': 32, 'non_relocation_bytes': 264, 'equal_non_relocation_bytes': 264, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [38, 39, 40, 41, 85, 86, 87, 88, 113, 114, 115, 140, 141, 142, 143, 206, 207, 208, 209, 226, 227, 228, 251, 252, 253, 254, 274, 275, 276, 277], 'non_relocation_difference_offsets': []}", 'scalar 0x46dc810 103', 'write_str 0x1686bd0 626', 'write_char 0x1686b70 91', 'write_fmt 0x168aa10 11', 'decimal_common_shortest 0x167c040 746', 'decimal_common_exact 0x167bc20 977', 'exponential_common_shortest 0x167c360 875', '+ python3 -B -O -m unittest -v tests/test_l1_shared_high_float_115.py', 'test_outer (tests.test_l1_shared_high_float_115.FloatFormatter.test_outer) ... ok', 'test_scalar_and_controls (tests.test_l1_shared_high_float_115.FloatFormatter.test_scalar_and_controls) ... ok', '', '----------------------------------------------------------------------', 'Ran 2 tests in 0.624s', '', 'OK']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')
_exact_packet_check()

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "rates", HERE.parent / "RE-001-node115-l1shared-high-rates/verify.py")
rates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rates)
from byte_progress import compare, digest, require

tag3 = rates.tag3
START = 0x44db400
SCALAR = 0x46dc810
CONVERSIONS = [(0x167c040, 798, "decimal_common_shortest"),
               (0x167bc20, 1049, "decimal_common_exact"),
               (0x167c360, 967, "exponential_common_shortest")]
OUTER = [(38,"488d35",b"Float"), (85,"488d35",b"("), (113,"e8","scalar"),
         (140,"488d35",b"(\n"), (206,"488d05","adapter"), (226,"e8","scalar"),
         (251,"488d35",b",\n"), (274,"488d35",b")")]
INNER = [(25,"660f280d",struct.pack("<QQ", (1<<63)-1, (1<<63)-1)),
         (37,"660f2e0d",struct.pack("<d", 1e16)), (51,"f20fc20d",struct.pack("<d", 1e-4)),
         (89,"e9","short"), (107,"e9","exact"), (123,"e9","exp")]
NODE_OUTER = [0x7d3305,0x46e7c4,SCALAR,0x46e7c5,0x64078f8,SCALAR,0x46e7c2,0x46e84d]
NODE_INNER = [0x450180,0x459298,0x459b50]+[a for a,_,_ in CONVERSIONS]


def check(image, pc, body, rows, specs, expected, callbacks, linked):
    require(len(rows) == len(specs) == len(expected), "field count")
    destinations = []
    for r, (off, op, role), target in zip(rows, specs, expected):
        kind = 4 if op in ("e8", "e9") else 2
        require((r["offset"], r["kind"]) == (off, kind), "field offset or kind")
        # cmpltsd has a trailing predicate byte after the displacement.
        extra = int(op == "f20fc20d")
        va = tag3.decode(body, pc, off, op)+extra
        if linked:
            require(va == r["symbol_va"]+r["addend"]+4+extra, "ELF relocation")
        if target is not None:
            require(va == target, "redirected operand")
        if role == "adapter":
            require(image.read(".data.rel.ro", va, 24) == struct.pack("<QQQ", 0, 24, 8), "header")
            require([image.relative[va+i] for i in [24,32,40]] == callbacks, "callbacks")
        elif isinstance(role, bytes):
            if op == "488d35":
                require(body[off+4:off+9] == b"\xba"+struct.pack("<I", len(role)), "length")
            require(image.read(".rodata", va, len(role)) == role, "literal mismatch")
        destinations.append(va)
    return destinations


def build(node):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/"probe"
        shutil.copyfile(HERE/"probe.rs", path.with_suffix(".rs"))
        subprocess.run(rates.COMMAND, cwd=d, check=True)
        elf = tag3.Image(path)
        pc = elf.symbol("<&T as core::fmt::Debug>::fmt", 296)
        sym, = [l.split()[-1] for l in subprocess.check_output(["nm","-S",path], text=True)
                .splitlines() if l.startswith(f"{pc:016x} ")]
        source, fields = rates.unlinked(Path(d), {pc:sym})[pc]
    scalar = elf.symbol("<&probe::Scalar as core::fmt::Debug>::fmt", 127)
    witnesses = {"scalar": rates.witness(node, elf, SCALAR, scalar, 127)}
    callbacks, tails = [], []
    for va, size, method in rates.PAD:
        x = elf.symbol("<core::fmt::builders::PadAdapter as core::fmt::Write>::"+method, size)
        callbacks.append(x)
        witnesses[method] = rates.witness(node, elf, va, x, size)
    for va, size, method in CONVERSIONS:
        x = elf.symbol("core::fmt::float::float_to_"+method+"::<f64>", size)
        tails.append(x)
        witnesses[method] = rates.witness(node, elf, va, x, size)
    linked, target = elf.function(pc, 296), node.function(START, 296)
    rel = elf.fields(pc, 296)
    require([(r["offset"], r["kind"]) for r in fields] ==
            [(r["offset"], r["kind"]) for r in rel], "object fields")
    require(all(source[o:o+4] == bytes(4) for o,_,_ in OUTER), "object displacements")
    require(compare(source, linked, fields)["relocation_qualified"], "link changed code")
    result = compare(source, target, fields)
    require(result["relocation_qualified"], "non-relocation difference")
    refs = check(elf, pc, linked, rel, OUTER,
                 [None,None,scalar,None,None,scalar,None,None], callbacks, True)
    target_refs = check(node, START, target, rel, OUTER, NODE_OUTER, [x[0] for x in rates.PAD], False)
    inner = elf.fields(scalar, 127)
    helper_refs = check(elf, scalar, elf.function(scalar,127), inner, INNER, [None]*3+tails, [], True)
    check(node, SCALAR, node.function(SCALAR,127), inner, INNER, NODE_INNER, [], False)
    return source, dict(target_sha256=tag3.SHA, start=START, end=START+296, comparison=result,
                        target_body_sha256=digest(target), source_body_sha256=digest(source),
                        relocations=fields, linked_fields=rel, linked_start=pc, linked_hex=linked.hex(),
                        linked_refs=refs, target_refs=target_refs, scalar_refs=helper_refs,
                        target_scalar_refs=NODE_INNER, witnesses=witnesses)


def controls(node, record):
    count = 0
    for pc, length, specs, rows, expected in [
        (START, 296, OUTER, record["linked_fields"], NODE_OUTER),
        (SCALAR, 127, INNER, record["witnesses"]["scalar"]["fields"], NODE_INNER),
    ]:
        body = node.function(pc, length)
        for i, (off, _, _) in enumerate(specs):
            corrupt = bytearray(body)
            corrupt[off] ^= 1
            wrong = [dict(x, kind=9) if i == j else x for j, x in enumerate(rows)]
            for code, fields in [(corrupt, rows), (body, wrong)]:
                try:
                    check(node, pc, code, fields, specs, expected, [x[0] for x in rates.PAD], False)
                except ValueError:
                    count += 1
                else:
                    raise ValueError("mutation survived")
    return count


if __name__ == "__main__":
    rust = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, tag3.SHA, rust)
    print(" ".join(rates.COMMAND))
    node = tag3.Image(tag3.NODE, True)
    a, b = build(node), build(node)
    require(a == b, "two-build drift")
    body, data = a
    data["rejected"] = controls(node, data)
    print("two builds agree", digest(body), "rejected", data["rejected"])
    print(hex(START), data["comparison"])
    for name, row in data["witnesses"].items():
        print(name, hex(row["target"]), row["comparison"]["equal_non_relocation_bytes"])
    for filename, payload in [("records.json", (json.dumps(data, indent=2)+"\n").encode()),
                              ("body.bin", body)]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(payload)
        else:
            require(path.read_bytes() == payload, filename + " drift")
