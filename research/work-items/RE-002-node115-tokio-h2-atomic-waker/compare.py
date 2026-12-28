"""Compare unmodified rustc sections and a local executable to node #115 H2 functions."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import shutil
import tomllib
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


def inputs(args):
    origin = args.input_root/"research/work-items/RE-002-i3929-h2-tracing-log-census/harness"
    for rel, sha in {
            "Cargo.toml": "c0cce46963dfa263f96e76df8c0df3fd5b6a6bdb9b822a259c3b17f313fb7ad0",
            "src/lib.rs": "f1c3974acc6482c328c437d76c1a0a670ed078350c8740529b232ab99bcb45f0",
            "src/main.rs": "b5103f23f5dd9c347ba24d9935ab2e591312cbc5ac09e350eb834707bcccffe7",
            "Cargo.lock": "0ecb88bf5af23ace1f1f621b542d7afecbf35e23b7509f10325d5d5cf51e8928"}.items():
        get(origin/rel, sha)
    lock = get(HERE/"Cargo.lock", "87069612078792fd588fd3622f99ff4d93dfc7a280cba478a9a52ce5691d169d")
    old = tomllib.loads((origin/"Cargo.lock").read_text(encoding="utf-8"))
    new = tomllib.loads(lock.decode())
    assert old.keys() == new.keys()
    assert len(old["package"]) == len(new["package"])
    changes = []
    for a, b in zip(old["package"], new["package"]):
        if a != b:
            assert a["name"] == b["name"] and a["version"] == "0.3.34" and b["version"] == "0.3.31"
            assert {k for k in a if a[k] != b[k]} == {"version", "checksum"}
            changes.append(a["name"])
    assert changes == ["futures-channel", "futures-core"]
    if args.build:
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
        for out, use_old in [(args.negative_dir, True), (args.target_dir, False)]:
            assert not out.exists()
            harness = out/"src"
            shutil.copytree(origin, harness)
            if not use_old:
                (harness/"Cargo.lock").write_bytes(lock)
            env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS="-C save-temps")
            subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j3"],
                           cwd=harness, env=env, check=True)


def classify(name):
    if name.startswith("_ZN2h25proto9ping_pong8PingPong9recv_ping17h"):
        return "ping"
    if ("drop_in_place$LT$h2..proto..connection..ConnectionInner$LT$" in name
            and "hyper..proto..h2..SendBuf$LT$bytes..bytes..Bytes" in name):
        return "connection"
    return None


def build_rows(root):
    release = root/"release"
    files = [obj for obj in (release/"deps").glob("hl_h2_probe-*.rcgu.o")
             if any(s in obj.read_bytes() for s in (b"ConnectionInner", b"ping_pong8PingPong9recv_ping"))]
    rows = objects(files, classify)
    sha, copies = linked(release/"hl_h2_probe", classify)
    print("Local executable", sha, "object functions", len(rows), "linked copies", len(copies))
    return sha, rows, copies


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


SITES = {
    "connection": (0x146c9e0, 0x152a4c0, 0x15a9940, 0x15ba4b0, 0x15da6d0, 0x15ef2f0,
                   0x16a4140, 0x16b70e0, 0x16cc130, 0x16db2c0, 0x16f17f0, 0x1718d00,
                   0x172faf0, 0x2a9efc0, 0x2a9f150),
    "ping": (0x17a5b10,),
}


def collect(args):
    # Read all four compiler and linker outputs before opening the captured node.
    new_sha, outputs, local = build_rows(args.target_dir)
    old_sha, controls, earlier = build_rows(args.negative_dir)
    here = args.input_root/HSE
    prior_bytes = get(here/"bodies.bin", BODY_SHA)
    prior = {r["start"]: r for r in json.loads(get(here/"census.json", CENSUS_SHA))["records"]}
    path = ROOT/"artifacts/node/115/hl-node"
    node = get(path, TARGET)
    frames = frame_index(path)
    elf = ELFFile(io.BytesIO(node))
    text, ro = [elf.get_section_by_name(name) for name in (".text", ".rodata")]
    bias = text["sh_addr"]-text["sh_offset"]
    packed = bytearray()
    records, variants, linked_rows = [], [], []
    for family, sites in SITES.items():
        copies = [(d, b) for d, b in outputs if d["family"] == family]
        negatives = [(d, b) for d, b in controls if d["family"] == family]
        desc, code = copies[0]
        old_desc, old = negatives[0]
        fields = desc["relocations"]
        for source, body in copies:
            assert body == code and bare(source["relocations"]) == bare(fields)
        for source, body in negatives:
            assert body == old and bare(source["relocations"]) == bare(fields)
        assert len(code) == len(old) == (398 if family == "connection" else 1214)
        differences = [i for i, (a, b) in enumerate(zip(old, code)) if a != b]
        start = 132 if family == "connection" else 276
        assert differences == list(range(start, start+6)), differences
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        current = [x.mnemonic for x in md.disasm(code[start:start+6], start)]
        negative = [x.mnemonic for x in md.disasm(old[start:start+6], start)]
        assert current == ["lock and"] and negative == ["xor", "xchg"]
        position = len(packed)
        packed.extend(code)
        variants.append(dict(family=family, copies=[d for d, _ in copies],
                             negative_copies=[d for d, _ in negatives], changed_offsets=differences))
        print(family, digest(code), len(copies), "copies", "previous", digest(old), len(negatives), "copies")
        for u in sites:
            assert frames[u] == u+len(code)
            assert text["sh_addr"] <= u < frames[u] <= text["sh_addr"]+text["sh_size"]
            native = node[u-bias:frames[u]-bias]
            prior_row = prior[u]
            assert prior_row["end"] == frames[u] and prior_row["target_body_sha256"] == digest(native)
            assert classify(prior_row["source_symbol"]) == family
            off = prior_row["source_offset"]
            assert prior_bytes[off:off+len(old)] == old
            assert prior_row["source_body_sha256"] == digest(old)
            assert bare(fields) == prior_row["relocations"]
            previous = compare(old, native, fields)
            result = compare(code, native, fields)
            assert not previous["relocation_qualified"] and not result["raw_equal"]
            assert previous["non_relocation_difference_offsets"] == differences
            assert result["relocation_qualified"]
            assert previous["raw_equal_bytes"] == prior_row["raw_equal_bytes"]
            assert result["raw_equal_bytes"] == previous["raw_equal_bytes"]+6
            negative_controls(code, native, fields)
            labels = {}
            if family == "ping":
                labels = {413: b"recv PING USER ack", 1071: b"assertion failed: self.pending_pong.is_none()",
                          1103: b"pending_ping should be for shutdown"}
            literals = observations(native, u, ro, labels)
            records.append(dict(id=prior_row["id"], start=u, end=frames[u], family=family, source_offset=position,
                                length=len(code), source_body_sha256=digest(code), target_body_sha256=digest(native),
                                relocations=fields, comparison=result, historical=previous, literals=literals))
            direct = []
            for role, values in [("current", local), ("previous", earlier)]:
                candidates = [(d, b) for d, b in values if d["family"] == family]
                assert candidates
                for item, body in candidates:
                    actual = compare(body, native, fields)
                    assert not actual["raw_equal"]
                    assert actual["non_relocation_difference_offsets"] == ([] if role == "current" else differences)
                    direct.append(dict(**item, role=role, comparison=actual))
            linked_rows.append(dict(start=u, comparisons=direct))
            print(hex(u), previous["raw_equal_bytes"], "to", result["raw_equal_bytes"], "of", len(code),
                  "non-relocation", result["equal_non_relocation_bytes"], "linked copies checked", len(direct))
    count = sum(len(r["relocations"]) for r in records)
    equal = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    total = sum(r["length"] for r in records)
    print("Compiler", equal, "of", total, "newly matching", 6*len(records))
    print("Controls", total-4*count, "flips", count, "omitted relocations", len(records), "earlier bodies")
    return {
        "bodies.bin": bytes(packed),
        "records.json": dict(target_sha256=TARGET, bodies_sha256=digest(packed), historical_sha256=BODY_SHA,
                             variants=variants, records=records),
        "local-link.json": dict(target_sha256=TARGET, current_sha256=new_sha, previous_sha256=old_sha,
                                comparisons=linked_rows),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--input-root", default=ROOT, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--negative-dir", required=True, type=Path)
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    args.negative_dir = args.negative_dir.resolve()
    inputs(args)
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
