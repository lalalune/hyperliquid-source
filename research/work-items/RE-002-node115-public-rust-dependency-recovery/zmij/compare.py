"""Compare the complete zmij static formatting data and its formatter references."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

PACKET = Path(__file__).resolve().parents[1]
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-keepalive-source-115"))
from compare_sources import Object
from keepalive_source115 import Image, TARGET_SHA, decoded, need, sha

LOCK = ROOT / "research/work-items/RE-002-node115-unmined-crates-wave19-census/harness/Cargo.lock"
FORMATTERS = {"f32": 0x5d0e0a0, "f64": 0x5d0e4c0}
RUSTC = ["rustc", "+1.95.0"]


def build(archive, scratch):
    packages = tomllib.loads(LOCK.read_text(encoding="utf-8"))["package"]
    checksum, = [p["checksum"] for p in packages if p["name"] == "zmij" and p["version"] == "1.0.23"]
    need(sha(archive.read_bytes()) == checksum, "published zmij archive digest")
    with tarfile.open(archive) as source:
        source.extractall(scratch, filter="data")
    cmd = [*RUSTC, "zmij-1.0.23/src/lib.rs", "--crate-name", "zmij", "--crate-type=rlib",
           "--edition=2021", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3",
           "-Coverflow-checks=yes", "-Ccodegen-units=1", "--emit=obj", "-o", "zmij.o"]
    subprocess.run(cmd, cwd=scratch, check=True)
    return Object((scratch / "zmij.o").read_bytes()), checksum, cmd


def extract(obj, symbol):
    offset, size = symbol["value"], symbol["size"]
    data = obj.contents(symbol["section"])
    need(size > 0 and offset + size <= len(data), "complete source symbol")
    return data[offset:offset + size]


def main(archive):
    version = subprocess.check_output(RUSTC + ["-vV"], text=True)
    need("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc commit")
    with tempfile.TemporaryDirectory() as directory:
        obj, checksum, cmd = build(archive, Path(directory))
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    need(sha(target) == TARGET_SHA, "node #115 digest")
    im = Image(target)
    symbols = obj.symbols(obj.names.index(".symtab"))
    table, = [s for s in symbols if "4zmij11STATIC_DATA17h" in s["name"] and s["info"] & 15 == 1]
    data = extract(obj, table)
    fields = obj.relas()
    need(not any(r["owner"] == table["section"] for r in fields), "no data relocations")
    sec, = [s for s in im.secs if s["name"] == ".rodata"]
    start = target.find(data)
    need(start != -1 and target.find(data, start + 1) == -1, "one full-object match in ELF")
    need(sec["offset"] <= start and start + len(data) <= sec["offset"] + sec["size"], "rodata bounds")
    base = sec["address"] + start - sec["offset"]
    refs = []
    for kind, va in FORMATTERS.items():
        selector = "_$LT$" + kind + "$u20$as$u20$zmij..private..Sealed$GT$20write_to_zmij_buffer"
        sym, = [s for s in symbols if selector in s["name"] and s["info"] & 15 == 2]
        source = extract(obj, sym)
        need(sym["value"] == 0 and im.fde_of(va) == (va, va + len(source)), "equal formatter extent")
        body = im.read(va, len(source))
        instructions = {ins.address - va + ins.disp_offset: ins for ins in decoded(im, va, va + len(body))
                        if ins.mnemonic == "lea" and ins.disp_size == 4}
        source_fields = [r for r in fields if r["owner"] == sym["section"]]
        mask = set()
        for r in source_fields:
            off = r["offset"]
            need(r["kind"] in {2, 4, 9} and 0 <= off <= len(source) - 4, "known source rel32 kind")
            mask.update(range(off, off + 4))
        need(all(a == b or i in mask for i, (a,b) in enumerate(zip(source, body, strict=True))),
             "complete formatter matches outside its recorded source relocations")
        offsets = []
        for r in source_fields:
            if r["symbol"]["section"] != table["section"]:
                continue
            off = r["offset"]
            need(r["kind"] == 2 and r["addend"] == -4 and r["symbol"]["value"] == table["value"],
                 "PC32 reference to start of data")
            instruction = instructions[off]
            need("rip" in instruction.op_str and va + off + 4 == instruction.address + instruction.size,
                 "RIP-relative LEA displacement at source field")
            displacement = struct.unpack_from("<i", body, off)[0]
            need(va + off + 4 + displacement == base, "captured LEA lands at full matching table")
            offsets.append({"source_offset":off, "target_instruction_va":hex(instruction.address),
                            "instruction_hex":bytes(instruction.bytes).hex(), "target_data_va":hex(base),
                            "relocation":"R_X86_64_PC32", "addend":r["addend"]})
        need(len(offsets) == {"f32":2, "f64":1}[kind], "formatter table references")
        refs.append({"kind":kind, "source_symbol":sym["name"], "start":hex(va), "end":hex(va+len(body)),
                     "source_body_sha256":sha(source), "target_body_sha256":sha(body),
                     "equal_raw":sum(a==b for a,b in zip(source, body, strict=True)),
                     "equal_unmasked":len(body)-len(mask), "relocation_bytes":len(mask), "table_refs":offsets})
    captured = im.read(base, len(data))
    controls = {"last_byte_change_rejected":data[:-1]+bytes([data[-1]^1]) != captured,
                "one_byte_shift_rejected":im.read(base+1,len(data)) != data,
                "one_byte_truncation_rejected":data[:-1] != captured}
    need(all(controls.values()), "data comparison controls")
    return {"target":TARGET_SHA, "rustc":version.splitlines(), "crate":"zmij 1.0.23", "license":"MIT",
            "archive_sha256":checksum, "command":cmd, "source_data_symbol":table["name"],
            "source_section":obj.names[table["section"]], "source_sha256":sha(data), "bytes":len(data),
            "target_data_start":hex(base), "target_data_end":hex(base+len(data)), "target_sha256":sha(captured),
            "equal_raw":sum(a==b for a,b in zip(data,captured,strict=True)), "source_data_relocations":0,
            "full_target_occurrences":1, "controls":controls, "formatters":refs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    print(json.dumps(main(parser.parse_args().archive.resolve()), indent=2, sort_keys=True))
