#!/usr/bin/env python3
"""Reproduce the negative node #115 fill-fee distributor identity attempt.

Default mode authenticates the target and replay candidate, then requires the
recorded relocation-qualified mismatch. --build performs two fresh offline
locked rustc 1.95.0 builds and checks bytes, relocations and FDE rows. --write
regenerates the candidate and raw evidence from one fresh build. A negative
result is expected: this packet never asserts byte identity.
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3C1AE50
END = 0x3C1B378
NEEDLE = "distribute_fee"
SOURCE = PACKET / "harness/fees/src/lib.rs"
RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
COMPARE_KEYS = (
    "bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
    "equal_non_relocation_bytes", "raw_equal", "relocation_qualified",
    "raw_difference_offsets", "non_relocation_difference_offsets",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def target_image():
    data = TARGET.read_bytes()
    need(sha(data) == TARGET_SHA256, "target digest")
    return data


def va_to_off(img, va):
    phoff, = struct.unpack_from("<Q", img, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", img, 0x36)
    for i in range(phnum):
        p_type, _flags, off, vaddr, _pa, filesz = struct.unpack_from(
            "<IIQQQQ", img, phoff + i * phentsize)
        if p_type == 1 and vaddr <= va < vaddr + filesz:
            return off + va - vaddr
    raise SystemExit("FAIL: unmapped VA " + hex(va))


def target_bytes(img, start=START, end=END):
    first = va_to_off(img, start)
    last = va_to_off(img, end - 1)
    need(last - first == end - start - 1, "target extent crosses segments")
    return img[first:first + end - start]


def build():
    version = subprocess.run(
        ["rustc", "+1.95.0", "--version"], capture_output=True,
        text=True, check=True).stdout.strip()
    need(version == RUSTC, "compiler version: " + version)
    tmp = tempfile.mkdtemp(prefix="fee-distribution-115-")
    env = dict(os.environ, CARGO_TARGET_DIR=tmp)
    subprocess.run([
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "-p", "fee_credit_115", "--", "--emit=obj",
    ], cwd=PACKET / "harness", env=env, check=True)
    objs = sorted((Path(tmp) / "release/deps").glob("fee_credit_115-*.o"))
    need(len(objs) == 1, "one harness object")
    return objs[0]


def symname(elf, sym):
    if sym.name:
        return sym.name
    return elf.get_section(sym["st_shndx"]).name


def extract(obj):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    with open(obj, "rb") as stream:
        elf = ELFFile(stream)
        syms = list(elf.get_section_by_name(".symtab").iter_symbols())
        pattern = "10FeeTracker%d%s17h" % (len(NEEDLE), NEEDLE)
        hits = [s for s in syms if s["st_info"]["type"] == "STT_FUNC"
                and pattern in s.name]
        need(len(hits) == 1, "unique distributor symbol")
        sym = hits[0]
        sec = elf.get_section(sym["st_shndx"])
        body = sec.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]
        rels = []
        for rs in elf.iter_sections():
            if isinstance(rs, RelocationSection) and rs["sh_info"] == sym["st_shndx"]:
                st = elf.get_section(rs["sh_link"])
                for rel in rs.iter_relocations():
                    off = rel["r_offset"] - sym["st_value"]
                    if 0 <= off < len(body):
                        rels.append(dict(
                            offset=off, width=4, kind=rel["r_info_type"],
                            addend=rel["r_addend"],
                            symbol=symname(elf, st.get_symbol(rel["r_info_sym"]))))
        return sym.name, body, sorted(rels, key=lambda row: row["offset"])


def unwind_block(path, start, end):
    output = subprocess.run(
        ["readelf", "-wF", str(path)], capture_output=True,
        text=True, check=True).stdout
    want = "pc=%016x..%016x" % (start, end)
    blocks = [block for block in output.split("\n\n") if want in block]
    need(len(blocks) == 1, "one FDE " + want)
    return "\n".join(line.rstrip() for line in blocks[0].strip().splitlines()) + "\n"


def cfi_rows(block):
    lines = block.strip().splitlines()
    length = lines[0].split()[1]
    start = int(lines[0].split("pc=")[1].split("..")[0], 16)
    rows = []
    for line in lines[2:]:
        fields = line.split()
        rows.append([hex(int(fields[0], 16) - start)] + fields[1:])
    return dict(length=length, rows=rows)


def disassembly(path, symbol=None, target=False):
    cmd = ["objdump", "-drwC", "--no-show-raw-insn"]
    if target:
        cmd += ["--start-address=" + hex(START), "--stop-address=" + hex(END)]
    else:
        cmd += ["-j", ".text." + symbol]
    cmd.append(str(path))
    text = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return text.replace(str(path), "<target>" if target else "<candidate-object>")


def relocation_shape(rels):
    return [(r["offset"], r["width"], r["kind"], r["addend"], r["symbol"]) for r in rels]


def check(img, body, rels, record):
    target = target_bytes(img)
    need(len(target) == END - START == record["target"]["length"], "target length")
    need(sha(target) == record["target"]["body_sha256"], "target body digest")
    need(sha(SOURCE.read_bytes()) == record["candidate"]["source_sha256"], "source digest")
    need(len(body) == record["candidate"]["length"], "candidate length")
    need(sha(body) == record["candidate"]["body_sha256"], "candidate digest")
    need(relocation_shape(rels) == [tuple(x) for x in record["candidate"]["relocations"]],
         "candidate relocation records")
    need(len(body) != len(target), "extent mismatch must remain visible")
    prefix = target[:len(body)]
    result = compare(body, prefix, rels)
    for key in COMPARE_KEYS:
        need(result[key] == record["prefix_comparison"][key], "recorded " + key)
    need(not result["raw_equal"] and not result["relocation_qualified"],
         "candidate must not acquire identity credit")

    # Equal-length padding with the target tail is only a corruption control,
    # never a comparison normalization: all residual prefix differences remain.
    padded = body + target[len(body):]
    need(len(padded) == len(target), "padding control extent")
    need(not compare(padded, target, rels)["relocation_qualified"],
         "target-tail padding must not hide the mismatch")
    corrupt = bytearray(body)
    corrupt[0] ^= 1
    need(sha(corrupt) != record["candidate"]["body_sha256"],
         "one-bit candidate corruption control")
    return result


def write_evidence(img):
    obj = build()
    symbol, body, rels = extract(obj)
    target = target_bytes(img)
    prefix_result = compare(body, target[:len(body)], rels)
    need(not prefix_result["relocation_qualified"], "negative result expected")
    target_fde = cfi_rows(unwind_block(TARGET, START, END))
    candidate_fde = cfi_rows(unwind_block(obj, 0, len(body)))
    record = {
        "schema_version": 1,
        "work_item": "RE-004-node115-fee-distribution-identity",
        "component": "fees",
        "result": "negative-no-identity",
        "target": {
            "path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256,
            "start": hex(START), "end": hex(END), "length": len(target),
            "body_sha256": sha(target), "fde": target_fde,
            "uncompared_tail_bytes_after_candidate": len(target) - len(body),
        },
        "candidate": {
            "symbol": symbol, "length": len(body), "body_sha256": sha(body),
            "source_sha256": sha(SOURCE.read_bytes()),
            "relocations": [list(x) for x in relocation_shape(rels)],
            "fde": candidate_fde,
        },
        "compiler": RUSTC + ", cargo rustc --release --offline --locked -- --emit=obj; opt-level=3, overflow-checks=true, default codegen units, no LTO",
        "prefix_comparison": {key: prefix_result[key] for key in COMPARE_KEYS},
        "comparison_scope": "candidate versus the equal-length target prefix only; the target tail is not masked or transplanted",
    }
    (PACKET / "candidate.bin").write_bytes(body)
    (PACKET / "comparison.json").write_text(json.dumps(record, indent=1) + "\n")
    (PACKET / "target-disassembly.txt").write_text(disassembly(TARGET, target=True))
    (PACKET / "candidate-disassembly.txt").write_text(disassembly(obj, symbol=symbol))
    (PACKET / "target-unwind.txt").write_text(unwind_block(TARGET, START, END))
    (PACKET / "candidate-unwind.txt").write_text(unwind_block(obj, 0, len(body)))
    print("wrote negative evidence: candidate %d B, target %d B" % (len(body), len(target)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    need(not (args.build and args.write), "--build and --write are exclusive")
    img = target_image()
    if args.write:
        write_evidence(img)
        return
    record = json.loads((PACKET / "comparison.json").read_text())
    body = (PACKET / "candidate.bin").read_bytes()
    rels = [dict(offset=x[0], width=x[1], kind=x[2], addend=x[3], symbol=x[4])
            for x in record["candidate"]["relocations"]]
    result = check(img, body, rels, record)
    if args.build:
        first_obj = build()
        second_obj = build()
        first_symbol, first_body, first_rels = extract(first_obj)
        second_symbol, second_body, second_rels = extract(second_obj)
        need(first_symbol == second_symbol == record["candidate"]["symbol"], "two-build symbol")
        need(first_body == second_body == body, "two fresh builds reproduce candidate bytes")
        need(relocation_shape(first_rels) == relocation_shape(second_rels) == relocation_shape(rels),
             "two fresh builds reproduce relocations")
        check(img, first_body, first_rels, record)
        target_fde = cfi_rows(unwind_block(TARGET, START, END))
        first_fde = cfi_rows(unwind_block(first_obj, 0, len(first_body)))
        second_fde = cfi_rows(unwind_block(second_obj, 0, len(second_body)))
        need(target_fde == record["target"]["fde"], "recorded target FDE rows")
        need(first_fde == second_fde == record["candidate"]["fde"], "two-build candidate FDE rows")
        need(target_fde != first_fde, "FDE mismatch must remain visible")
        need(disassembly(first_obj, symbol=first_symbol) ==
             (PACKET / "candidate-disassembly.txt").read_text(), "fresh focused disassembly")
        print("two offline locked builds: candidate bytes, relocations, disassembly and FDE rows reproduced")
    print("NEGATIVE (expected): candidate %d B versus target %d B" % (len(body), END - START))
    print("target-prefix comparison: raw equal %d/%d; relocation-masked %d; non-relocation equal %d/%d" % (
        result["raw_equal_bytes"], result["bytes"], result["relocation_bytes"],
        result["equal_non_relocation_bytes"], result["non_relocation_bytes"]))
    print("controls: target-tail padding rejected; one-bit candidate corruption changes digest")
    print("OK: negative evidence reproduced; no byte identity and no registry credit")


if __name__ == "__main__":
    main()
