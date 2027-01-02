"""Compare unmodified rustc sections and a local executable to four node #115 Vec drop FDEs."""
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
HSE = "research/work-items/RE-002-i3929-harness-same-extent-census"
BODY_SHA = "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3"
CENSUS_SHA = "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"
WIDE = (88, 576)
NARROW = (24, 144)
BEFORE = (8, 192)
SITES = {0x22fa780: WIDE, 0x36ceaa0: NARROW, 0x38eb4f0: NARROW, 0x3d82cb0: NARROW}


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


def compiler_output(target):
    """The object and local ELF are complete before the target is opened."""
    release = target/"release"
    obj, = sorted((release/"deps").glob("hl_vecdrop_bin-*.hl_vecdrop_bin.*rcgu.o"))
    exe = release/"hl_vecdrop_bin"
    raw = obj.read_bytes()
    program = exe.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    binary = ELFFile(io.BytesIO(program))
    assert elf["e_type"] == "ET_REL" and binary["e_machine"] == elf["e_machine"] == "EM_X86_64"
    symbols = {s.name: s for s in binary.get_section_by_name(".symtab").iter_symbols()}
    rows = {}
    for num, section in enumerate(elf.iter_sections()):
        name = section.name
        if not name.startswith(".text.") or "drop_in_place" not in name or "Entry" not in name:
            continue
        match = re.search(r"Entry\$LT\$(\d+)_usize\$C\$(\d+)_usize", name)
        p, n = map(int, match.groups())
        layout = (8*p, 8*(p+n+1))
        assert layout not in rows
        code = section.data()
        rela, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == num]
        table = elf.get_section(rela["sh_link"])
        fields = []
        for rel in rela.iter_relocations():
            symbol = table.get_symbol(rel["r_info_sym"])
            dest = symbol.name or elf.get_section(symbol["st_shndx"]).name
            offset = rel["r_offset"]
            assert code[offset:offset+4] == bytes(4)
            fields.append(dict(offset=offset, width=4, kind=rel["r_info_type"],
                               addend=rel["r_addend"], symbol=dest))
        direct, free, retry, free_again, unwind, failure = fields
        assert [f["kind"] for f in fields] == [4, 9, 4, 9, 4, 9]
        assert all(f["addend"] == -4 for f in fields)
        assert direct["symbol"] == retry["symbol"] and "Member" in direct["symbol"]
        assert free["symbol"] == free_again["symbol"] == "_rjem_sdallocx"
        assert unwind["symbol"] == "_Unwind_Resume" and "panic_in_cleanup" in failure["symbol"]
        symbol = name.removeprefix(".text.")
        link = symbols[symbol]
        sec = binary.get_section(link["st_shndx"])
        off = link["st_value"]-sec["sh_addr"]
        linked = sec.data()[off:off+link["st_size"]]
        assert compare(code, linked, fields)["relocation_qualified"] and code != linked
        rows[layout] = (symbol, code, fields, linked)
    assert set(rows) == {WIDE, NARROW, BEFORE, (80, 576), (88, 568), (16, 144), (24, 152)}
    print("Local object", digest(raw), "executable", digest(program))
    return rows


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


def witness(node, frames, bias):
    """Independent caller geometry, never used to write a call or a displacement."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    examples = []
    for u, checks in [
            (0x2784a20, {135: ("call", 0x231c200), 218: ("lea", 88), 246: ("lea", 576),
                         256: ("call", 0x2311260), 357: ("lea", 576), 367: ("call", 0x2311260)}),
            (0x231c200, {478: ("add", 576), 698: ("mov", 576), 869: ("call", 0x22fa780)}),
            (0x36e5c20, {186: ("call", 0x3e11100), 244: ("call", 0x36ceaa0)}),
            (0x3e11100, {560: ("add", 144), 684: ("add", 144)}),
            (0x3887210, {44: ("call", 0x3dc0f90), 235: ("call", 0x356d9c0),
                         391: ("call", 0x38eb4f0), 412: ("call", 0x38eb4f0)}),
            (0x356d9c0, {338: ("lea", 144), 374: ("mov", 24), 588: ("lea", 144), 620: ("mov", 24)}),
            (0x3dc0f90, {296: ("mov", 144), 307: ("add", 144), 902: ("call", 0x3d82cb0)})]:
        assert u not in SITES
        instructions = {i.address-u: i for i in md.disasm(node[u-bias:frames[u]-bias], u)}
        for off, (name, val) in checks.items():
            op = instructions[off]
            last = op.operands[-1]
            value = last.mem.disp if last.type == capstone.CS_OP_MEM else last.imm
            assert op.mnemonic == name and val == value, (hex(u), off, op.mnemonic, op.op_str)
            examples.append([u, off, name, val])
    return examples


def collect(args):
    outputs = compiler_output(args.target_dir)
    here = args.input_root/HSE
    prior_bytes = get(here/"bodies.bin", BODY_SHA)
    census = json.loads(get(here/"census.json", CENSUS_SHA))
    prior = {r["start"]: r for r in census["records"]}
    node_path = ROOT/"artifacts/node/115/hl-node"
    node = get(node_path, TARGET)
    frames = frame_index(node_path)
    section = ELFFile(io.BytesIO(node)).get_section_by_name(".text")
    bottom = section["sh_addr"]
    limit = bottom+section["sh_size"]
    bias = bottom-section["sh_offset"]
    context = witness(node, frames, bias)
    packed = bytearray()
    variants = []
    selected = {}
    for layout, (symbol, code, fields, linked) in sorted(outputs.items()):
        entry = dict(field_offset=layout[0], stride=layout[1], symbol=symbol, source_offset=len(packed),
                     length=len(code), source_body_sha256=digest(code), relocations=fields)
        packed.extend(code)
        variants.append(entry)
        for u, end in frames.items():
            if end-u != len(code) or not bottom <= u < end <= limit:
                continue
            comparison = compare(code, node[u-bias:end-bias], fields)
            if comparison["relocation_qualified"]:
                assert u not in selected
                selected[u] = layout
    assert selected == SITES, selected

    records, local = [], []
    for u, layout in SITES.items():
        end = frames[u]
        assert end == u+195
        target = node[u-bias:end-bias]
        symbol, code, fields, linked = outputs[layout]
        variant, = [v for v in variants if v["symbol"] == symbol]
        result = compare(code, target, fields)
        assert result["relocation_qualified"] and not result["raw_equal"]
        assert result["equal_non_relocation_bytes"] == 171
        assert [r["offset"] for r in fields] == [49, 95, 145, 177, 185, 191]
        controls = []
        for alt, (_, other, rel, _) in sorted(outputs.items()):
            if layout == alt:
                continue
            if len(other) != len(code):
                controls.append(dict(layout=alt, length=len(other)))
            else:
                bad = compare(other, target, rel)
                assert not bad["relocation_qualified"]
                controls.append(dict(layout=alt, length=len(other), comparison=bad))
        rejected = outputs[BEFORE][1]
        before = compare(rejected, target, outputs[BEFORE][2])
        assert len(before["non_relocation_difference_offsets"]) == 7
        if u in prior:
            old = prior[u]
            assert not old["relocation_qualified"] and old["end"] == end
            assert old["target_body_sha256"] == digest(target) and "signal_hook_registry" in old["source_symbol"]
            pos = old["source_offset"]
            assert rejected == prior_bytes[pos:pos+195] and digest(rejected) == old["source_body_sha256"]
            assert old["raw_equal_bytes"] == before["raw_equal_bytes"] == 166
            uid = old["id"]
        else:
            assert u == 0x3d82cb0
            uid = "node115-alt-l1map-library-3d82cb0"
            assert digest(code) == "4bcd88fdee320817d46d372dc8489f7aeff42dc5422acf4acbcd6f9a54b4bd96"
        excluded = {j for field in fields for j in range(field["offset"], field["offset"]+4)}
        for pos in range(len(code)):
            if pos not in excluded:
                bad = bytearray(code)
                bad[pos] ^= 1
                assert not compare(bad, target, fields)["relocation_qualified"]
        for index in range(len(fields)):
            assert not compare(code, target, fields[:index]+fields[index+1:])["relocation_qualified"]
        real = compare(linked, target, fields)
        assert not real["raw_equal"] and real["relocation_qualified"]
        records.append(dict(id=uid, start=u, end=end, target_body_sha256=digest(target), **variant,
                            comparison=result, controls=controls))
        local.append(dict(start=u, symbol=symbol, local_body_sha256=digest(linked), comparison=real))
        print(uid, "compiler", result["raw_equal_bytes"], "of 195, non-relocation 171/171,",
              "local executable", real["raw_equal_bytes"], "of 195")
    print("Controls", len(records)*6, "alternative layouts,", len(records)*171,
          "non-relocation flips,", len(records)*6, "omitted relocations")
    return {
        "bodies.bin": bytes(packed),
        "records.json": dict(target_sha256=TARGET, bodies_sha256=digest(packed), historical_sha256=BODY_SHA,
                             witnesses=context, variants=variants, records=records),
        "local-link.json": dict(target_sha256=TARGET, comparisons=local),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--input-root", default=ROOT, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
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
            assert (HERE/name).read_bytes() == output, name
        print(digest(output), name)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python -O")
    main()
