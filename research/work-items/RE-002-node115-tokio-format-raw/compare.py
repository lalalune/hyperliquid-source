"""Compare unmodified rustc sections and a local executable to 22 node #115 forwarding and cleanup FDEs."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/"tools"))
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Candidate selector, complete-frame address, caller and instruction offset,
# optional (vtable address, dispatch slot byte offset, payload size), and
# optional (instruction offset within caller, literal bytes).
SITES = [
    ("DEBUG_BOX", 0x14cb250, 0x15b4d00, 67, (0x64001c0, 24, 16), (31, b"CompoundPolicy")),
    ("EXPECTED_REF", 0x15ebb90, 0x14a1910, 55, None, (67, b"\x0finvalid length ")),
    ("EXPECTED_REF", 0x1717e50, 0x173d830, 48, None, (60, b"\x0finvalid length ")),
    ("EXPECTED_REF", 0x2d49fb0, 0x17f94a0, 248, None, (260, b"\x0finvalid value: ")),
    ("DEBUG_REF", 0x2e54530, 0x2e50480, 138, None, (32, b"http::Error")),
    ("DEBUG_BOX", 0x2e69510, 0x2e723f0, 126, None, (31, b"hyper::Error")),
    ("DEBUG_BOX", 0x2e869e0, 0x2e7eed0, 322, None, (29, b"ConnectError")),
    ("DISPLAY_REF", 0x1455e50, 0x14566a0, 69, None, (145, b"\n\nCaused by:")),
    ("DISPLAY_REF", 0x146a920, 0x2cc9e30, 219, (0x644e708, 32, 16), None),
    ("CLEANUP", 0x178dcf0, 0x178e5d0, 327, (0x6414cb8, 0, 16), (815, b"Stream")),
    ("URI_AUTHORITY", 0x2e4e180, 0x2e4f8b0, 110, None, (57, b"\xc0\x03://")),
    ("DISPLAY_BOX_REF", 0x2e68d70, 0x2e725e0, 69, None, (88, b"\xc0\x02: ")),
    ("DISPLAY_BOX_REF", 0x2e85260, 0x2e7f0b0, 70, None, (82, b"\x02: ")),
    ("DISPLAY_BOX_REF", 0x5bdb6a0, 0x5bd7df0, 99, None, (62, b"Block access list not")),
    ("DISPLAY_BOX_REF", 0x5c68510, 0x15b89d0, 73, None, (26, b"signature::Error")),
    ("DEBUG_BOX_REF", 0x14c28b0, 0x15b4d00, 107, (0x64001e0, 24, 8), (60, b"trigger")),
    ("DEBUG_BOX_REF", 0x2c7c080, 0x2cd3aa0, 56, (0x644efa0, 24, 8), (49, b"inner")),
    ("DEBUG_BOX_REF", 0x4747b90, 0x4747760, 71, (0x6495060, 24, 8), (30, b"ConsoleAppender")),
    ("DEBUG_BOX_REF", 0x5ca6850, 0x5ca7ea0, 709, (0x64c4038, 24, 8), (702, b"error")),
    ("EXPECTED_STR", 0x1529d40, 0x1514780, 43, (0x63fc768, 24, 16), (99, b"\x0einvalid type: ")),
    ("EXPECTED_STR", 0x26a1970, 0x1fee770, 325, (0x6427968, 24, 16), None),
    ("EXPECTED_STR", 0x38dba20, 0x37e7360, 43, (0x646d6f0, 24, 16), (99, b"\x0einvalid type: ")),
]


def digest(body):
    return sha256(body).hexdigest()


def get(path, expected):
    content = path.read_bytes()
    assert digest(content) == expected, path
    return content


def build(target):
    assert not target.exists(), "use a fresh target directory"
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j2"],
                   cwd=HERE/"harness", env=env, check=True)


def pointers(path, names):
    """Follow the probe's pointer relocations to the actual compiler symbols."""
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    out = {}
    for name in names:
        rela = elf.get_section_by_name(".rela.data.rel.ro."+name)
        field, = rela.iter_relocations()
        assert field["r_info_type"] == 1 and field["r_offset"] == 0 and field["r_addend"] == 0
        symbol = elf.get_section(rela["sh_link"]).get_symbol(field["r_info_sym"])
        reference = symbol.name or elf.get_section(symbol["st_shndx"]).name.removeprefix(".text.")
        assert reference.startswith("_ZN")
        out[name] = reference
    return out


def relative(elf):
    return {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8}


def artifacts(target_dir):
    """Select complete, unrelocated functions in both files before opening the capture."""
    release = target_dir/"release"
    obj, = sorted((release/"deps").glob("hl_format_probe-*.hl_format_probe.*.rcgu.o"))
    selectors = pointers(obj, sorted({name for name, *_ in SITES}))
    code = {}
    provenance = {}
    files = [obj, *sorted((release/"deps").glob("hl_format_probe-*.serde_core-*.rcgu.o"))]
    for path in files:
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        relocations = {s["sh_info"] for s in elf.iter_sections() if s["sh_type"] in ("SHT_RELA", "SHT_REL")}
        for symbol in elf.get_section_by_name(".symtab").iter_symbols():
            if not symbol["st_size"] or symbol.name not in selectors.values():
                continue
            assert symbol["st_info"]["type"] == "STT_FUNC"
            index = symbol["st_shndx"]
            assert index not in relocations
            section = elf.get_section(index)
            assert section.name == ".text."+symbol.name and symbol["st_value"] == 0
            assert symbol["st_size"] == section["sh_size"] and symbol.name not in code
            code[symbol.name] = section.data()
            provenance[symbol.name] = dict(object=path.name, object_sha256=digest(raw), symbol=symbol.name)
    assert set(code) == set(selectors.values())
    path = release/"hl_format_probe"
    program = path.read_bytes()
    elf = ELFFile(io.BytesIO(program))
    local = relative(elf)
    syms = {s.name: s for s in elf.get_section_by_name(".symtab").iter_symbols() if s["st_size"]}
    independent = {}
    for name, symbol in selectors.items():
        linked = syms[symbol]
        address = local[syms[name]["st_value"]]
        assert linked["st_value"] == address and linked["st_info"]["type"] == "STT_FUNC"
        section = elf.get_section(linked["st_shndx"])
        start = address-section["sh_addr"]
        assert section.data()[start:start+linked["st_size"]] == code[symbol]
        independent[name] = (code[symbol], dict(selector=name, linked_address=address, **provenance[symbol]))
    print("Compiler object", digest(obj.read_bytes()), "local executable", digest(program))
    return independent, digest(program)


def observations(text, address, ro, labels):
    """Check RIP-relative literal uses independently. No target operand enters any local body."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ops = {op.address-address: op for op in md.disasm(text, address)}
    data = ro.data()
    out = []
    for key, expected in labels.items():
        op = ops[key]
        assert op.mnemonic == "lea" and op.operands[1].mem.base == capstone.x86.X86_REG_RIP
        literal = op.address+op.size+op.operands[1].mem.disp
        index = literal-ro["sh_addr"]
        assert 0 <= index <= len(data)-len(expected)
        assert data[index:index+len(expected)] == expected
        out.append(dict(instruction_offset=key, address=literal, literal_hex=expected.hex()))
    return out


def frame_index(path):
    frames = {}
    pattern = re.compile(rb" FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", path], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            parsed = pattern.search(line)
            if parsed:
                u, end = (int(x, 16) for x in parsed.groups())
                assert u not in frames
                frames[u] = end
        assert proc.wait() == 0
    return frames


def collect(args):
    independent, local_sha = artifacts(args.target_dir)
    path = ROOT/"artifacts/node/115/hl-node"
    node = get(path, TARGET)
    frames = frame_index(path)
    elf = ELFFile(io.BytesIO(node))
    text, ro, dr = [elf.get_section_by_name(name) for name in (".text", ".rodata", ".data.rel.ro")]
    bias = text["sh_addr"]-text["sh_offset"]
    data_bias = dr["sh_addr"]-dr["sh_offset"]
    dynamic = relative(elf)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def body(u):
        assert text["sh_addr"] <= u < frames[u] <= text["sh_addr"]+text["sh_size"]
        return node[u-bias:frames[u]-bias]

    def witness(u, caller, site, table, literal):
        content = body(caller)
        op = next(i for i in md.disasm(content, caller) if i.address == caller+site)
        if op.mnemonic == "lea":
            mem = op.operands[1].mem
            assert mem.base == capstone.x86.X86_REG_RIP
            dest = op.address+op.size+mem.disp
        else:
            assert op.mnemonic == "call" and op.operands[0].type == capstone.CS_OP_IMM
            dest = op.operands[0].imm
        notes = dict(caller=caller, caller_sha256=digest(content), site=site, instruction=op.mnemonic)
        if table is None:
            assert dest == u
        else:
            base, slot, size = table
            assert dest == base and dynamic[base+slot] == u
            assert dr["sh_addr"] <= base and base+max(slot+8, 24) <= dr["sh_addr"]+dr["sh_size"]
            assert struct.unpack_from("<QQ", node, base-data_bias+8) == (size, 8)
            notes.update(vtable=base, slot=slot, payload_size=size)
            if slot == 0:
                formatter = dynamic[base+24]
                notes["option_debug"] = observations(body(formatter), formatter, ro,
                                                     {38: b"Some", 89: b"None"})
        if literal:
            notes["literal"] = observations(content, caller, ro, dict([literal]))
        return notes

    packed = bytearray()
    variants = {}
    for name, (source, info) in independent.items():
        variants[name] = dict(**info, source_offset=len(packed), length=len(source),
                              source_body_sha256=digest(source))
        packed.extend(source)
    records = []
    for name, u, caller, site, table, literal in SITES:
        src = independent[name][0]
        native = body(u)
        assert native == src, (name, hex(u), len(native), len(src))
        result = compare(src, native, [])
        assert result["raw_equal"] and result["raw_equal_bytes"] == len(src)
        context = witness(u, caller, site, table, literal)
        aliases = sorted(k for k, (b, _) in independent.items() if b == native)
        assert aliases == (["DEBUG_BOX", "DEBUG_REF", "EXPECTED_REF"]
                           if name in ("DEBUG_BOX", "DEBUG_REF", "EXPECTED_REF") else [name])
        for pos in range(len(src)):
            changed = bytearray(src)
            changed[pos] ^= 1
            assert not compare(changed, native, [])["raw_equal"]
        for k, (other, _) in independent.items():
            if k not in aliases and len(other) == len(src):
                assert not compare(other, native, [])["raw_equal"]
        try:
            witness(u+1, caller, site, table, literal)
        except AssertionError:
            pass
        else:
            raise AssertionError("wrong function address was accepted")
        records.append(dict(id=f"node115-tokio-format-raw-{u:x}", start=u, end=frames[u],
                            target_body_sha256=digest(native), comparison=result, context=context,
                            aliases=aliases, **variants[name]))
        print(hex(u), name, len(src), "raw object and executable equal, caller", hex(caller))
    total = sum(r["length"] for r in records)
    assert (len(records), total) == (22, 384)
    print("Matched", len(records), "FDEs", total, "bytes without masking. Rejected", total,
          "single-byte flips and", len(records), "wrong addresses")
    return {
        "bodies.bin": bytes(packed),
        "records.json": dict(target_sha256=TARGET, bodies_sha256=digest(packed),
                             local_executable_sha256=local_sha, records=records),
    }


# Original local output stays pinned. Different link layouts are rechecked
# against their own object sections in artifacts() before this comparison.
BUILD_SPECIFIC = {"local_executable_sha256", "linked_address", "object_sha256"}
RECORD_SHA = "6a01769495508edb75c99da0879611382e94bb472f4ef941d695095d479e8f3e"


def stable(value):
    if isinstance(value, list):
        return [stable(x) for x in value]
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k not in BUILD_SPECIFIC}
    return value


def check_output(name, output, strict):
    if name != "records.json":
        assert (HERE/name).read_bytes() == output, name
        return
    original = get(HERE/name, RECORD_SHA)
    if strict:
        assert original == output, name
    else:
        assert stable(json.loads(original)) == stable(json.loads(output)), name
        if original != output:
            print("Local build metadata differs. Compiler sections and target comparisons are identical.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--strict-local", action="store_true", help="Require identical local provenance as well")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        build(args.target_dir)
    for name, output in collect(args).items():
        if not isinstance(output, bytes):
            output = (json.dumps(output, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(output)
        else:
            check_output(name, output, args.strict_local)
        print(digest(output), name)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python -O")
    main()
