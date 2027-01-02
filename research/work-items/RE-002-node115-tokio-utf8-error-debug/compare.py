"""Compare unmodified rustc sections and a local executable to the node #115 Utf8Error Debug formatters."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import re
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
def digest(body):
    return sha256(body).hexdigest()


def get(path, expected):
    content = path.read_bytes()
    assert digest(content) == expected, path
    return content



def classify(name):
    if "4core3str5error" in name and "9Utf8Error" in name and name.endswith("3fmt5Debug3fmt"):
        return "Utf8Error"
    return None


def build(target):
    assert not target.exists()
    target.mkdir(parents=True)
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    subprocess.run(["rustc", "+1.95.0", HERE/"probe.rs", "--edition=2021", "-O",
                    "-C", "lto=thin", "-C", "overflow-checks=yes", "-C", "save-temps",
                    "-o", "probe"], cwd=target, check=True)


def objects(paths, classify):
    """Use symbols and the object's own RELA sections. Keep one record for each emitted copy."""
    rows = []
    for obj in sorted(paths):
        raw = obj.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        table = elf.get_section_by_name(".symtab")
        sections = list(elf.iter_sections())
        by_index = {s["sh_info"]: s for s in sections if s["sh_type"] == "SHT_RELA"}
        for symbol in table.iter_symbols():
            family = classify(symbol.name)
            if family is None or symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                continue
            index = symbol["st_shndx"]
            section = sections[index]
            code = section.data()
            assert section.name.startswith(".text.") and symbol["st_value"] == 0
            assert symbol["st_size"] == len(code)
            relocs = by_index[index]
            assert sections[relocs["sh_link"]].name == ".symtab"
            fields = []
            for rel in relocs.iter_relocations():
                target = table.get_symbol(rel["r_info_sym"])
                name = target.name or sections[target["st_shndx"]].name
                offset = rel["r_offset"]
                assert code[offset:offset+4] == bytes(4)
                assert rel["r_info_type"] in (2, 4, 9, 41, 42)
                fields.append(dict(offset=offset, width=4, kind=rel["r_info_type"],
                                   addend=rel["r_addend"], symbol=name))
            desc = dict(family=family, symbol=symbol.name, object=obj.name,
                        object_sha256=digest(raw), section=section.name, relocations=fields)
            rows.append((desc, code))
    return rows


def linked(path, classify):
    program = path.read_bytes()
    elf = ELFFile(io.BytesIO(program))
    assert elf["e_type"] in ("ET_EXEC", "ET_DYN") and elf["e_machine"] == "EM_X86_64"
    rows = []
    for symbol in elf.get_section_by_name(".symtab").iter_symbols():
        family = classify(symbol.name)
        if family is None or symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
            continue
        section = elf.get_section(symbol["st_shndx"])
        start = symbol["st_value"]
        off = start-section["sh_addr"]
        body = section.data()[off:off+symbol["st_size"]]
        rows.append((dict(family=family, symbol=symbol.name, local_start=start, sha256=digest(body)), body))
    return digest(program), sorted(rows, key=lambda pair: pair[0]["local_start"])


def bare(fields):
    return [{k: f[k] for k in ("offset", "width", "kind", "addend")} for f in fields]


def negative_controls(code, target, fields):
    excluded = {j for f in fields for j in range(f["offset"], f["offset"]+4)}
    assert len(excluded) == 4*len(fields)
    for i in range(len(code)):
        if i not in excluded:
            changed = bytearray(code)
            changed[i] ^= 1
            assert not compare(changed, target, fields)["relocation_qualified"]
    for i in range(len(fields)):
        assert not compare(code, target, fields[:i]+fields[i+1:])["relocation_qualified"]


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
        out.append(dict(instruction_offset=key, address=literal, value=expected.decode("ascii")))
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
    (source, code), = objects(sorted(args.target_dir.glob("probe.probe.*rcgu.o")), classify)
    local_sha, copies = linked(args.target_dir/"probe", classify)
    (local, executable), = copies
    print("Object", source["object_sha256"], "local executable", local_sha)
    fields = source["relocations"]
    assert len(fields) == 8 and len(code) == len(executable) == 221
    root = args.input_root/HSE
    old_data = get(root/"bodies.bin", BODY_SHA)
    prior = {r["start"]: r for r in json.loads(get(root/"census.json", CENSUS_SHA))["records"]}
    path = ROOT/"artifacts/node/115/hl-node"
    node = get(path, TARGET)
    frames = frame_index(path)
    elf = ELFFile(io.BytesIO(node))
    text, ro = [elf.get_section_by_name(name) for name in (".text", ".rodata")]
    bias = text["sh_addr"]-text["sh_offset"]
    records, checks = [], []
    labels = {31: b"Utf8Error", 60: b"valid_up_to", 100: b"error_len"}
    for u in (0x14bba70, 0x2b7b980, 0x2e58110):
        end = frames[u]
        assert text["sh_addr"] <= u < end <= text["sh_addr"]+text["sh_size"]
        assert end-u == len(code)
        target = node[u-bias:end-bias]
        p = prior[u]
        assert p["end"] == end and digest(target) == p["target_body_sha256"]
        assert "h2..proto..streams..flow_control..FlowControl" in p["source_symbol"]
        pos = p["source_offset"]
        old = old_data[pos:pos+len(code)]
        assert digest(old) == p["source_body_sha256"]
        previous = compare(old, target, p["relocations"])
        current = compare(code, target, fields)
        actual = compare(executable, target, fields)
        assert previous["raw_equal_bytes"] == p["raw_equal_bytes"] == 187
        assert not previous["relocation_qualified"]
        assert current["relocation_qualified"] and actual["relocation_qualified"]
        assert not current["raw_equal"] and not actual["raw_equal"]
        assert current["equal_non_relocation_bytes"] == current["raw_equal_bytes"] == 189
        negative_controls(code, target, fields)
        literals = observations(target, u, ro, labels)
        for off in labels:
            wrong = dict(labels)
            wrong[off] = b"FlowControl"
            try:
                observations(target, u, ro, wrong)
            except AssertionError:
                pass
            else:
                raise AssertionError("incorrect literal was accepted")
        records.append(dict(id=p["id"], start=u, end=end, source_offset=0, source_body_sha256=digest(code),
                            length=len(code), target_body_sha256=digest(target), relocations=fields,
                            literals=literals, comparison=current, historical=previous))
        checks.append(dict(start=u, comparison=actual))
        print(hex(u), "previous", previous["raw_equal_bytes"], "compiler", current["raw_equal_bytes"],
              "local executable", actual["raw_equal_bytes"], "of", len(code), "non-relocation 189/189")
    print("Controls 9 incorrect literals, 567 non-relocation flips, 24 omitted fields, 3 prior bodies")
    return {
        "bodies.bin": code,
        "records.json": dict(target_sha256=TARGET, bodies_sha256=digest(code), historical_sha256=BODY_SHA,
                             compiler=source, records=records),
        "local-link.json": dict(target_sha256=TARGET, executable_sha256=local_sha, local=local, comparisons=checks),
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
