#!/usr/bin/env python3
"""Verify the RE-001-enum-registries-115 packet (RE-001).

Checks, in order:
1. The bound artifact digest matches provenance/artifacts.json.
2. MANIFEST.sha256 matches every packet file.
3. Every objdump excerpt regenerates byte-for-byte from the real
   binary (fresh objdump run).
4. The census reproduces registries.tsv byte-for-byte.
5. Three seeded random gate spots from the excerpts match a fresh
   objdump run and the raw bytes at that address.
6. The parse helpers' threshold/hash/memcmp claims and the type-14
   4-byte store; the serialize cases' registry lea, reverse scan and
   shared assign jump.
7. The .init_array RELATIVE relocation (slot 96 -> thunk 0x60c8710)
   and the thunk's jump to the initializer 0x60c78a0.
8. The model tests in tests/test_enum_registries_115.py pass.

Usage: python3 verify.py  (run from the repo root)
Prints ALL CHECKS PASSED on success.
"""

import hashlib
import json
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
BIN = ROOT / "work" / "hl-node-115.bin"
TESTS = ROOT / "tests" / "test_enum_registries_115.py"

FAILURES = []


def check(name, ok, detail=""):
    print(("PASS" if ok else "FAIL"), name, detail)
    if not ok:
        FAILURES.append(name)


def run(cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def normalized_excerpt(text):
    """Accept GNU's two spellings of the observed implicit segment operands."""
    return (text.replace("\trep stos %eax,%es:(%rdi)", "\trep stos %eax,(%rdi)")
                .replace("\trep movsb %ds:(%rsi),%es:(%rdi)", "\trep movsb (%rsi),(%rdi)"))


EXPECTED_RECORDS_EXACT = {'task': 'RE-001', 'work_item': 'RE-001-enum-registries-115', 'artifact': {'node': 115, 'file': 'work/hl-node-115.bin', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'question': "Pin, for node #115, the seven named-enum registries of the OptionTypeInfo maps: their name->value tables, how they are built at load time, how names are parsed to values and values serialized back to names, and which code reads them. Resolves #4237's first open unknown (the seven .bss enum registries' name lists).", 'initializer': {'function': '0x60c78a0..0x60c870d', 'note': '__static_initialization_and_destruction_0v: builds all twelve registries from stack-built record arrays (49 string-ctor calls). Re-shipped byte-identical from #4237.', 'init_array_slot': 96, 'thunk': '0x60c8710..0x60c8719', 'thunk_action': 'jmp 0x60c78a0', 'relocation': {'offset': '0x63f39c8', 'type': 'RELATIVE', 'addend': '0x60c8710'}, 'layout': {'first': '0x6506fa0', 'last': '0x6507260', 'stride': '0x40', 'count': 12}}, 'registries': [{'address': '0x6506fa0', 'enum': 'PrepopulateBlobCache', 'option_type': None, 'builder': '0x60c6f10', 'container': 'unordered_map', 'entries': [{'name': 'kDisable', 'value': 0, 'literal': '0x44d1a9'}, {'name': 'kFlushOnly', 'value': 1, 'literal': '0x4497e7'}], 'entry_count': 2}, {'address': '0x6506fe0', 'enum': 'Temperature', 'option_type': 24, 'builder': '0x60c69c0', 'container': 'unordered_map', 'entries': [{'name': 'kUnknown', 'value': 0, 'literal': '0x43d823'}, {'name': 'kHot', 'value': 4, 'literal': '0x44b530'}, {'name': 'kWarm', 'value': 8, 'literal': '0x44550a'}, {'name': 'kCold', 'value': 12, 'literal': '0x44780b'}], 'entry_count': 4}, {'address': '0x6507020', 'enum': 'CompactionStopStyle', 'option_type': 14, 'builder': '0x60c6470', 'container': 'unordered_map', 'entries': [{'name': 'kCompactionStopStyleSimilarSize', 'value': 0, 'literal': '0x966690'}, {'name': 'kCompactionStopStyleTotalSize', 'value': 1, 'literal': '0x43b655'}], 'entry_count': 2}, {'address': '0x6507060', 'enum': 'CompactionPri', 'option_type': 12, 'builder': '0x60c5e90', 'container': 'unordered_map', 'entries': [{'name': 'kByCompensatedSize', 'value': 0, 'literal': '0x44a501'}, {'name': 'kOldestLargestSeqFirst', 'value': 1, 'literal': '0x43422a'}, {'name': 'kOldestSmallestSeqFirst', 'value': 2, 'literal': '0x4332e1'}, {'name': 'kMinOverlappingRatio', 'value': 3, 'literal': '0x43c76a'}, {'name': 'kRoundRobin', 'value': 4, 'literal': '0x44a514'}], 'entry_count': 5}, {'address': '0x65070a0', 'enum': 'CompactionStyle', 'option_type': 11, 'builder': '0x60c5940', 'container': 'unordered_map', 'entries': [{'name': 'kCompactionStyleLevel', 'value': 0, 'literal': '0x44392c'}, {'name': 'kCompactionStyleUniversal', 'value': 1, 'literal': '0x437415'}, {'name': 'kCompactionStyleFIFO', 'value': 2, 'literal': '0x4454f5'}, {'name': 'kCompactionStyleNone', 'value': 3, 'literal': '0x439580'}], 'entry_count': 4}, {'address': '0x65070e0', 'enum': 'EncodingType', 'option_type': 16, 'builder': '0x60c53f0', 'container': 'unordered_map', 'entries': [{'name': 'kPlain', 'value': 0, 'literal': '0x43e89e'}, {'name': 'kPrefix', 'value': 1, 'literal': '0x444798'}], 'entry_count': 2}, {'address': '0x6507120', 'enum': 'CompressionType', 'option_type': 13, 'builder': '0x60c4ea0', 'container': 'unordered_map', 'entries': [{'name': 'kNoCompression', 'value': 0, 'literal': '0x44e06c'}, {'name': 'kSnappyCompression', 'value': 1, 'literal': '0x44a520'}, {'name': 'kZlibCompression', 'value': 2, 'literal': '0x44886c'}, {'name': 'kBZip2Compression', 'value': 3, 'literal': '0x44d187'}, {'name': 'kLZ4Compression', 'value': 4, 'literal': '0x44d199'}, {'name': 'kLZ4HCCompression', 'value': 5, 'literal': '0x4497bc'}, {'name': 'kXpressCompression', 'value': 6, 'literal': '0x442a8b'}, {'name': 'kZSTD', 'value': 7, 'literal': '0x43c789'}, {'name': 'kZSTDNotFinalCompression', 'value': 64, 'literal': '0x4497ce'}, {'name': 'kDisableCompressionOption', 'value': 255, 'literal': '0x445510'}], 'entry_count': 10}, {'address': '0x6507160', 'enum': 'ChecksumType', 'option_type': 15, 'builder': '0x60c4950', 'container': 'unordered_map', 'entries': [{'name': 'kNoChecksum', 'value': 0, 'literal': '0x448860'}, {'name': 'kCRC32c', 'value': 1, 'literal': '0x44ee55'}, {'name': 'kxxHash', 'value': 2, 'literal': '0x4497b4'}, {'name': 'kxxHash64', 'value': 3, 'literal': '0x43c77f'}, {'name': 'kXXH3', 'value': 4, 'literal': '0x441bfd'}], 'entry_count': 5}, {'address': '0x65071a0', 'enum': 'Temperature', 'option_type': None, 'builder': '0x60bdec0', 'container': 'map', 'entries': [{'name': 'kUnknown', 'value': 0, 'literal': '0x43d823'}, {'name': 'kHot', 'value': 4, 'literal': '0x44b530'}, {'name': 'kWarm', 'value': 8, 'literal': '0x44550a'}, {'name': 'kCold', 'value': 12, 'literal': '0x44780b'}], 'entry_count': 4}, {'address': '0x65071e0', 'enum': 'CompactionStopStyle', 'option_type': None, 'builder': '0x60bdc20', 'container': 'map', 'entries': [{'name': 'kCompactionStopStyleSimilarSize', 'value': 0, 'literal': '0x966690'}, {'name': 'kCompactionStopStyleTotalSize', 'value': 1, 'literal': '0x43b655'}], 'entry_count': 2}, {'address': '0x6507220', 'enum': 'CompactionPri', 'option_type': None, 'builder': '0x60bd980', 'container': 'map', 'entries': [{'name': 'kByCompensatedSize', 'value': 0, 'literal': '0x44a501'}, {'name': 'kOldestLargestSeqFirst', 'value': 1, 'literal': '0x43422a'}, {'name': 'kOldestSmallestSeqFirst', 'value': 2, 'literal': '0x4332e1'}, {'name': 'kMinOverlappingRatio', 'value': 3, 'literal': '0x43c76a'}, {'name': 'kRoundRobin', 'value': 4, 'literal': '0x44a514'}], 'entry_count': 5}, {'address': '0x6507260', 'enum': 'CompactionStyle', 'option_type': None, 'builder': '0x60bd6e0', 'container': 'map', 'entries': [{'name': 'kCompactionStyleLevel', 'value': 0, 'literal': '0x44392c'}, {'name': 'kCompactionStyleUniversal', 'value': 1, 'literal': '0x437415'}, {'name': 'kCompactionStyleFIFO', 'value': 2, 'literal': '0x4454f5'}, {'name': 'kCompactionStyleNone', 'value': 3, 'literal': '0x439580'}], 'entry_count': 4}], 'builders': {'0x60bd6e0': {'registry': '0x6507260', 'enum': 'CompactionStyle', 'container': 'map', 'key_compare': 'signed byte'}, '0x60bd980': {'registry': '0x6507220', 'enum': 'CompactionPri', 'container': 'map', 'key_compare': 'signed byte'}, '0x60bdc20': {'registry': '0x65071e0', 'enum': 'CompactionStopStyle', 'container': 'map', 'key_compare': '32-bit'}, '0x60bdec0': {'registry': '0x65071a0', 'enum': 'Temperature', 'container': 'map', 'key_compare': 'unsigned byte'}, '0x60c4950': {'registry': '0x6507160', 'enum': 'ChecksumType', 'container': 'unordered_map'}, '0x60c4ea0': {'registry': '0x6507120', 'enum': 'CompressionType', 'container': 'unordered_map'}, '0x60c53f0': {'registry': '0x65070e0', 'enum': 'EncodingType', 'container': 'unordered_map'}, '0x60c5940': {'registry': '0x65070a0', 'enum': 'CompactionStyle', 'container': 'unordered_map'}, '0x60c5e90': {'registry': '0x6507060', 'enum': 'CompactionPri', 'container': 'unordered_map'}, '0x60c6470': {'registry': '0x6507020', 'enum': 'CompactionStopStyle', 'container': 'unordered_map'}, '0x60c69c0': {'registry': '0x6506fe0', 'enum': 'Temperature', 'container': 'unordered_map'}, '0x60c6f10': {'registry': '0x6506fa0', 'enum': 'PrepopulateBlobCache', 'container': 'unordered_map'}}, 'builder_contracts': {'map': {'record': '{u8 key @ +0, std::string @ +8}', 'node_bytes': 72, 'args': '(registry=%rdi, first=%rsi, count=%edx)', 'insert': '_Rb_tree_insert_and_rebalance', 'key_widths': 'signed byte for CompactionStyle and CompactionPri, 32-bit for CompactionStopStyle, unsigned byte for Temperature'}, 'unordered_map': {'record': '{std::string @ +0, u8 value @ +0x20}', 'node_bytes': 56, 'args': '(registry=%rdi, first=%rsi, end=%rdx)', 'init': 'buckets ptr = &single_bucket, bucket_count = 1, element_count = 0, max_load_factor = 1.0f (0x3f800000)', 'hash_seed': '0xc70f6907'}}, 'parse': {'dispatch': 'fn-60bedc0, jump table 0x9786b4', 'helpers': {'11': {'helper': '0x60be160', 'registry': '0x65070a0', 'enum': 'CompactionStyle', 'field_bytes': 1}, '12': {'helper': '0x60be2b0', 'registry': '0x6507060', 'enum': 'CompactionPri', 'field_bytes': 1}, '13': {'helper': '0x60be400', 'registry': '0x6507120', 'enum': 'CompressionType', 'field_bytes': 1}, '14': {'helper': '0x60be7f0', 'registry': '0x6507020', 'enum': 'CompactionStopStyle', 'field_bytes': 4}, '15': {'helper': '0x60be550', 'registry': '0x6507160', 'enum': 'ChecksumType', 'field_bytes': 1}, '16': {'helper': '0x60be6a0', 'registry': '0x65070e0', 'enum': 'EncodingType', 'field_bytes': 1}, '24': {'helper': '0x60be940', 'registry': '0x6506fe0', 'enum': 'Temperature', 'field_bytes': 1}}, 'signature': '(registry=%rdi, name=%rsi, out=%rdx) -> 1 on hit, 0 on miss', 'threshold': 'element_count (+0x18) > 20 -> hash path (_ZSt11_Hash_bytes, seed 0xc70f6907, modulo bucket_count); otherwise linear scan of the element list from +0x10, comparing size then memcmp', 'live_path': 'linear: every registry has at most 10 entries', 'type_14_width': 'the type-14 helper 0x60be7f0 stores the hit with a 4-byte mov (mov 0x28(%rbx),%eax; mov %eax,(%r12)); the other six store one byte with movzbl/mov %al'}, 'serialize': {'dispatch': 'fn-60ba600, jump table 0x978650', 'cases': {'11': {'case': '0x60bb240', 'registry': '0x65070a0'}, '12': {'case': '0x60bb200', 'registry': '0x6507060'}, '13': {'case': '0x60bb1c0', 'registry': '0x6507120'}, '14': {'case': '0x60bb180', 'registry': '0x6507020'}, '15': {'case': '0x60bb140', 'registry': '0x6507160'}, '16': {'case': '0x60baaf8', 'registry': '0x65070e0'}, '24': {'case': '0x60bab40', 'registry': '0x6506fe0'}}, 'shape': 'linear reverse scan from registry +0x10, comparing node value byte @+0x28 with the stored value byte; on match jump to the shared assign block 0x60bab28 (basic_string::_M_assign); on exhaustion jump to the default path 0x60ba648', 'type_14_width': 'the type-14 case 0x60bb180 loads and compares 4 bytes (mov (%rdi),%eax; cmp 0x28(%rsi),%eax); the other six load/compare one byte'}, 'consumers': [{'function': '0x60b50c0..0x60b79a6', 'reads': ['0x6507260', '0x6507220', '0x65071e0'], 'shape': 'std::map find (key = byte at struct offset 0xe8 and siblings), then _M_assign the name into an output string; options serializer'}, {'function': '0x5d85480..0x5d878e2', 'reads': ['0x6507120'], 'shape': "walks the CompressionType registry's element list and keeps only entries whose value byte v satisfies 1 <= v <= 254 ((u8)(v-1) <= 0xfd); skips kNoCompression (0) and kDisableCompressionOption (0xff)"}, {'function': '0x60d8b10..0x60da1a7', 'reads': ['0x6507160'], 'shape': 'linear scan of the ChecksumType registry comparing node value @+0x28 with the signed byte at struct+0x50; on match _M_assign the name into an output string'}], 'not_a_consumer': {'function': '0x609fd10..0x609fd6c', 'note': 'dtor for the section-name strings; it references 0x6506fa0 only as a loop bound, never reads the PrepopulateBlobCache registry'}, 'compression_anomaly': {'as_built': 'kZSTDNotFinalCompression = 64 (0x40), kDisableCompressionOption = 255 (0xff)', 'upstream_header': 'kZSTDNotFinalCompression = 8, kDisableCompressionOption = 64 (0x40)', 'evidence': ['the initializer writes value bytes [0,1,2,3,4,5,6,7,0x40,0xff] into the ten CompressionType records at record+0x20; the builder reads the value from record+0x20', '0x08 is never written anywhere in 0x60c78a0', "the trailing movb $0xff at 0x60c7e47 sits exactly at the last record's value slot (dest -0x68 + 0x20 = -0x48)", "the 0x5d85480 consumer keeps registry values 1..254 and skips 0 and 0xff -- that filter only makes sense if the disable sentinel IS 0xff, so the binary's own code agrees with the as-built reading"], 'status': 'recorded as observed; the disagreement with the upstream header is left open, not smoothed over'}, 'atexit': {'dso': '0x64efa20', 'registrations': [{'dtor': '0x60b8c90', 'object': '0x6507260'}, {'dtor': '0x60b9410', 'object': '0x6507220'}, {'dtor': '0x60b9050', 'object': '0x65071e0'}, {'dtor': '0x60b88d0', 'object': '0x65071a0'}, {'dtor': '0x60b81f0', 'object': '0x6507160'}, {'dtor': '0x60b8350', 'object': '0x6507120'}, {'dtor': '0x60b7f30', 'object': '0x65070e0'}, {'dtor': '0x60b82a0', 'object': '0x65070a0'}, {'dtor': '0x60b7fe0', 'object': '0x6507060'}, {'dtor': '0x60b8140', 'object': '0x6507020'}, {'dtor': '0x60b8400', 'object': '0x6506fe0'}, {'dtor': '0x60b8090', 'object': '0x6506fa0', 'note': 'registered by a tail jmp to __cxa_atexit@plt, not a call'}]}, 'open_unknowns': ['PrepopulateBlobCache has no entry in the DBOptions or MutableDBOptions OptionTypeInfo maps; its entry lives in the second OptionTypeInfo map built by the static initializer 0x6089b50 (offset 0x144) -- follow-up', 'the exact C++ OptionType enum names for types 4 vs 6 and 3 vs 7 vs 8, and the names of types 5 and 23 (carried over from #4237)', 'the allow_2pc field unknown from #4237 block 26', 'the Temperature-map serializer 0x5e03db0 (reads 0x65071a0) and the second static initializer 0x6089b50 are cited, not shipped -- follow-ups']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main():
    _exact_packet_check()
    records = json.loads((HERE / "records.json").read_text())
    digest = records["artifact"]["sha256"]
    prov = json.loads((ROOT / "provenance" / "artifacts.json")
                      .read_text())
    match = any(digest in json.dumps(v) for v in prov.values()) \
        or digest in json.dumps(prov)
    check("artifact digest in provenance/artifacts.json", match, digest[:16])

    # 2. Manifest.
    manifest_ok = True
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        want, name = line.split(None, 1)
        got = hashlib.sha256((HERE / name.strip()).read_bytes()).hexdigest()
        if got != want:
            manifest_ok = False
            print("  manifest mismatch:", name)
    check("MANIFEST.sha256 matches packet files", manifest_ok)

    # 3. Excerpt regeneration.
    sys.path.insert(0, str(HERE))
    import export_excerpts
    with tempfile.TemporaryDirectory() as tmp:
        regen_ok = True
        for name, start, stop in export_excerpts.EXCERPTS:
            out = run(["objdump", "-d",
                       f"--start-address=0x{start:x}",
                       f"--stop-address=0x{stop:x}", "work/hl-node-115.bin"])
            if normalized_excerpt(out.stdout) != normalized_excerpt((HERE / name).read_text()):
                regen_ok = False
                print("  excerpt mismatch:", name)
        check("excerpts regenerate byte-for-byte", regen_ok)

        # 5. Three seeded random gate spots.
        lines = []
        for name, _, _ in export_excerpts.EXCERPTS:
            for line in (HERE / name).read_text().splitlines():
                m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$", line)
                if m:
                    lines.append((int(m.group(1), 16), m.group(2).strip(),
                                  m.group(3).strip()))
        random.seed(0)
        spots = random.sample(lines, 3)
        gate_ok = True
        data = BIN.read_bytes()
        for addr, hexbytes, asm in spots:
            out = run(["objdump", "-d",
                       f"--start-address=0x{addr:x}",
                       f"--stop-address=0x{addr + 16:x}",
                       "work/hl-node-115.bin"])
            fresh = [l for l in out.stdout.splitlines()
                     if l.strip().startswith(f"{addr:x}:")]
            if not fresh or asm not in fresh[0]:
                gate_ok = False
                print("  gate spot mismatch at", hex(addr))
                continue
            raw = data[addr - 0x1000:addr - 0x1000
                       + len(bytes.fromhex(hexbytes))]
            if raw.hex() != hexbytes.replace(" ", ""):
                gate_ok = False
                print("  gate spot raw-bytes mismatch at", hex(addr))
        check("3 seeded gate spots byte-for-byte vs fresh objdump "
              "and raw binary", gate_ok,
              ", ".join(hex(a) for a, _, _ in spots))

    # 4. Census reproduction.
    with tempfile.TemporaryDirectory() as tmp:
        import census
        saved = census.HERE
        census.HERE = Path(tmp)
        census.DUMP = HERE / "static-initializer-60c78a0.objdump.txt"
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            census.main()
        census.HERE = saved
        regen = (Path(tmp) / "registries.tsv").read_text()
        check("census reproduces registries.tsv",
              regen == (HERE / "registries.tsv").read_text())

    # 6. Parse-helper and serialize-case claims.
    parse_ok = True
    for option_type, helper in records["parse"]["helpers"].items():
        text = (HERE / f"parse-{helper['helper'][2:]}.objdump.txt") \
            .read_text()
        for needle in ["cmpq   $0x14,0x18(%rdi)", "_Hash_bytes", "memcmp"]:
            if needle not in text:
                parse_ok = False
                print("  parse helper missing", needle, helper)
        four = "mov    0x28(%rbx),%eax" in text
        if helper["field_bytes"] == 4 and not four:
            parse_ok = False
            print("  type-14 helper lacks the 4-byte store")
        if helper["field_bytes"] == 1 and four:
            parse_ok = False
            print("  non-14 helper has a 4-byte store")
    check("parse helpers: threshold/hash/memcmp, type-14 width",
          parse_ok)

    ser_ok = True
    fn = (HERE / "fn-60ba600.objdump.txt").read_text()
    for option_type, case in records["serialize"]["cases"].items():
        i = fn.find(case["case"][2:] + ":")
        seg = fn[i:i + 1500]
        if case["registry"][2:] not in seg or "0x28(%rsi),%al" not in seg \
                and "0x28(%rsi),%eax" not in seg:
            ser_ok = False
            print("  serialize case mismatch", case)
    check("serialize cases: registry lea, reverse scan, shared "
          "assign", ser_ok and "60bab28" in fn)

    # 7. init_array slot 96.
    rel = run(["readelf", "-r", "work/hl-node-115.bin"]).stdout
    m = re.search(r"0*63f39c8\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)",
                  rel)
    check(".init_array slot 96 RELATIVE -> thunk 0x60c8710",
          m is not None and int(m.group(1), 16) == 0x60C8710)
    thunk = (HERE / "init-thunk-60c8710.objdump.txt").read_text()
    check("thunk jumps to the initializer 0x60c78a0",
          "jmp    60c78a0" in thunk)

    # 8. Model tests.
    res = run([sys.executable, "-m", "pytest", "-q", str(TESTS)])
    check("model tests pass", res.returncode == 0,
          (res.stdout.strip().splitlines() or [""])[-1])

    print()
    if FAILURES:
        print("FAILURES:", ", ".join(FAILURES))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
