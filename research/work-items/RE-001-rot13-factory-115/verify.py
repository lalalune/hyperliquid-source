#!/usr/bin/env python3
"""Self-checks for this packet.

Run from the repo root:
    python3 research/work-items/RE-001-rot13-factory-115/verify.py

Checks: artifact digest, manifest, excerpt regeneration (byte-identical to
fresh objdump), FDE identities, raw-binary spot bytes, literals, lea
census, semantic-only records, and the model tests. Exits non-zero on any
failure.
"""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return bool(ok)


def sections(data: bytes):
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 0x3A)
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        _, _, _, addr, offset, size, _, _, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", data, off)
        out.append((addr, offset, size))
    return out


def read_va(data: bytes, secs, va: int, n: int) -> bytes:
    for addr, offset, size in secs:
        if addr <= va < addr + size:
            return data[offset + va - addr: offset + va - addr + n]
    raise ValueError(f"no section contains {va:#x}")


EXPECTED_FRAMES_EXACT = ['function\tfde_start\tfde_end', '0x5ff7120\t0x5ff7120\t0x5ff7419', '0x5ff7c90\t0x5ff7c90\t0x5ff8256', '0x5d405b0\t0x5d405b0\t0x5d40f32', '0x5d3f820\t0x5d3f820\t0x5d3f94d', '0x61d1540\t0x61d1540\t0x61d178b', '0x5ff0130\t0x5ff0130\t0x5ff01b5', '0x5ff0250\t0x5ff0250\t0x5ff02db', '0x5fef990\t0x5fef990\t0x5fef99c', '0x5fef9a0\t0x5fef9a0\t0x5fef9a9', '0x5fef9b0\t0x5fef9b0\t0x5fef9e3', '0x5fef9f0\t0x5fef9f0\t0x5fefa23', '0x5ff0300\t0x5ff0300\t0x5ff03e3', '0x5e32b10\t0x5e32b10\t0x5e32c65', '0x5e332c0\t0x5e332c0\t0x5e3354f', '0x5ff88c0\t0x5ff88c0\t0x5ff9c50', '0x6099ce0\t0x6099ce0\t0x6099e34']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'task': 'RE-001', 'work_item': 'RE-001-rot13-factory-115', 'question': "What does the 2-site RegisterOptions host 0x5ff7120 build, which option group does it register, and what does the shared map 0x65052c0 hold? This cluster is 2 of the 32 unanalysed RegisterOptions sites in #4372's 37-site census.", 'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'resolves': {'pr': 4372, 'open_unknown': "The 37-site RegisterOptions census lists the 0x5ff7120 host cluster (sites 0x5ff7279, 0x5ff7377) as 'not individually analysed'.", 'answer': "The host is the ROT13BlockCipher ':'-split factory: it builds a 0x28-byte ROT13BlockCipher, registers the group 'ROT13BlockCipherOptions' with the static map 0x65052c0 at both sites, and the map holds exactly one entry, 'block_size' (type 22, verification 1, flags 0x400, offset 0), inserted by the static initializer 0x5ff7c90."}, 'factory': {'address': '0x5ff7120', 'fde': '0x5ff7120..0x5ff7419', 'cpp_name': "rocksdb::(anonymous namespace)::ROT13BlockCipher factory (name inferred from the vtable typeinfo and the registry entry under 'ROT13'; the exact factory symbol is open)", 'signature': '(unused_arg, const std::string& spec, void** out_slot)', 'role': 'Create one ROT13BlockCipher from a spec string and replace the object in *out_slot, destroying the previous object via its vtable slot 1 when non-null.', 'spec_grammar': {'no_colon': 'block size defaults to 32 (0x20)', 'colon': "suffix after the first ':' is parsed base-10 (std::stoul family, strtoull via 0x61d1540); the prefix before ':' is never read", 'empty_or_nonnumeric_suffix': 'rejected (no conversion)', 'defensive_check': "if ':' position + 1 > size, basic_string::substr throws out_of_range (unreachable for a real find result; the no-colon case takes a separate path)"}, 'register_options_sites': [{'site': '0x5ff7279', 'path': 'colon', 'args': "(object, 'ROT13BlockCipherOptions' stack string, &object+0x20, map 0x65052c0)"}, {'site': '0x5ff7377', 'path': 'no-colon', 'args': "(object, 'ROT13BlockCipherOptions' from literal 0x443890, &object+0x20, map 0x65052c0)"}], 'object_layout': {'size': '0x28 bytes', 'vtable': '0x64cfea0 at +0x00', 'group_vector_triple': '+0x08 begin, +0x10 end, +0x18 capacity', 'block_size': "+0x20 (size_t N; the 'block_size' option field)"}, 'first_argument': 'rdi is overwritten immediately and never read; its C++ role (factory context / options pointer) is an open unknown', 'out_slot': '*rdx is an object-pointer slot: the old object (if any) is destroyed via its vtable slot 1 and the new object stored; whether the slot is a unique_ptr or a raw field is open', 'direct_e8_callers': 0, 'registry_reference': {'site': '0x5ff92b8', 'enclosing_fde': '0x5ff88c0..0x5ff9c50', 'entry': "factory address 0x5ff7120 + std::function manager 0x5fefab0 under the name 'ROT13' (literal 0x4487d6)", 'note': "The enclosing function's exact C++ name (builtin-cipher registry builder) is an open unknown."}}, 'group': {'name': 'ROT13BlockCipherOptions', 'name_literals': {'colon_path': "0x453e50 chunk + movabs 'rOptions' (23 chars)", 'no_colon_path': 'literal 0x443890'}, 'options_base': '&object+0x20', 'map': '0x65052c0'}, 'map': {'address': '0x65052c0', 'entries': 1, 'entry': {'key': 'block_size', 'key_literal': '0x43a5f7', 'type': 22, 'verification': 1, 'flags': '0x400', 'field_offset': 0}, 'record_layout': {'size': '0xb8 bytes', 'functions': '+0x08, +0x28, +0x48, +0x68, +0x88 (std::function)', 'pack': '+0xa8 (low dword = OptionType, high dword = OptionVerification)', 'flags': '+0xb0 (dword)'}, 'initializer': {'address': '0x5ff7c90', 'fde': '0x5ff7c90..0x5ff8256', 'insert_site': '0x5ff7fc4', 'insert_helper': '0x5d405b0', 'atexit_site': '0x5ff8016', 'map_destructor': '0x5d3f820', 'record_build': 'The record is built on the stack (pack 0x100000016 from literal 0x458f68 at record+0xa8, flags 0x400 at record+0xb0, field offset 0 -- the record is zero-initialized with no offset store), moved by the OptionTypeInfo move ctors 0x5e332c0 / 0x5e32b10 (which copy the +0xa8 pack and +0xb0 flags verbatim), then inserted; the key string is built afterwards in the vacated slot.', 'callback_pairs': {'record_1_provider': 'GOT 0x64ed980/0x64ed9a8 -> 0x5fefae0/0x5ffbde0', 'records_2_and_3': 'GOT 0x64ed988/0x64ed9b0 -> 0x5fefb10/0x5ffae10 (staged via -0x230)', 'note': "Each pair is one std::function's (manager, invoker); which record member each pair fills is an open unknown."}}, 'sibling_maps_same_initializer': [{'map': '0x6505300', 'key': 'provider', 'key_literal': '0x4453a1', 'insert_site': '0x5ff7e23'}, {'map': '0x6505280', 'key': 'cipher', 'key_literal': '0x439496', 'insert_site': '0x5ff814c'}], 'other_references': {'sibling_factory_0x5ff6a00': 'RegisterOptions at 0x5ff6af6 (0x38-byte object, same map)', 'sibling_factory_0x5ff6d60': 'RegisterOptions at 0x5ff6e51 (0x38-byte object, same map)', 'small_host_0x5ffabd0': 'RegisterOptions near 0x5ffacde (same map; host role open)', 'note': 'The sibling factories build 0x38-byte objects (not 0x28) and are separate work, not pinned here.'}}, 'vtable': {'address': '0x64cfea0', 'typeinfo': '0x64cf770', 'typeinfo_name': '*N7rocksdb12_GLOBAL__N_116ROT13BlockCipherE', 'cpp_name': 'rocksdb::(anonymous namespace)::ROT13BlockCipher', 'base_class': 'N7rocksdb11BlockCipherE (rocksdb::BlockCipher)', 'slots': 22, 'rot13_specific_slots': {'0': "D2 destructor 0x5ff0130: restores the Configurable vtable 0x64d3430, frees each group element's heap name string (0x30-byte steps over the vector), then frees the vector array", '1': 'D0 destructor 0x5ff0250 (D2 + operator delete)', '14': "Name() 0x5fef990 returns literal 0x4487d6 ('ROT13')", '19': '0x5fef9a0 returns object+0x20 (the block size N)', '20': '0x5fef9b0: for rcx in [0, object+0x20): buffer[rcx] += 13; then a zeroed 16-byte Status', '21': '0x5fef9f0: identical body to slot 20 (both add 13; the two slots are presumably the encode/decode entry points, but byte-wise +13 is not self-inverse -- a second pass adds 13 again)'}, 'shared_slots': 'Slots 2-8, 11 are the shared Configurable implementations; slot 9 (0x609d0e0), slot 10 (0x60986b0), slot 12 (0x609de80), slot 13 (0x609d980), slot 15 GetId (0x5d32a30), slot 16 (0x5d2e770), slot 17 (0x5d2ca00), slot 18 (0x5d2ca10) are pinned by #4328/#4334/#4349 and cited, not re-pinned.', 'transform_note': "The transform adds 13 (mod 256) to EVERY byte -- there is no alphabet check and no wraparound at 'z' ('n' + 13 is '{', not 'a'). It is a byte-wise +13 over the first N bytes, not letter-ROT13 and not self-inverse."}, 'suffix_parser': {'address': '0x61d1540', 'fde': '0x61d1540..0x61d178b', 'reached_via': 'tail-jump through 0x61d1ef0', 'behavior': 'Copies the suffix into a stack string, calls __isoc23_strtoull base 10, and validates the parse: no characters consumed -> invalid_argument path; the first unparsed character is dispatched through a jump table (0x97e998).', 'open_unknown': 'The exact set of accepted trailing characters after the digits (the jump-table cases) was not fully traced.'}, 'context_cited_not_repinned': {'register_options': {'address': '0x6099ce0', 'fde': '0x6099ce0..0x6099e34', 'note': 'Pinned by merged #3257 and #4372; cited only.'}, 'insert_helper': {'address': '0x5d405b0', 'fde': '0x5d405b0..0x5d40f32', 'note': 'Lazy init (bucket count 1, load factor 1.0f) + insert with key dedup by length + memcmp; the pair is 0xd8 bytes (key string 0x18 + 8-byte gap + record 0xb8); pair+0x20 maps to node+0x28. Cited from #4379; its copy mapping is re-verified here from the disassembly.'}, 'map_destructor': {'address': '0x5d3f820', 'fde': '0x5d3f820..0x5d3f94d', 'note': 'Reached only via __cxa_atexit; cited from #4379.'}, 'string_ctor': {'address': '0x5ff0300', 'fde': '0x5ff0300..0x5ff03e3', 'note': 'std::string ctor from a const char* literal.'}, 'record_move_ctors': {'addresses': ['0x5e32b10', '0x5e332c0'], 'note': 'OptionTypeInfo move ctors: move the five std::function members in 0x20-byte steps and copy the +0xa8 pack and +0xb0 flags verbatim.'}}, 'open_unknowns': ["The factory's first argument (rdi, never read) -- C++ role open.", 'The *out_slot container type (unique_ptr vs raw field) -- open.', "The registry builder 0x5ff88c0's exact C++ name -- open.", "The stoul wrapper's exact accepted trailing-character set -- open.", 'Which record std::function member each GOT callback pair fills.', 'The sibling 0x38-byte factories 0x5ff6a00 / 0x5ff6d60 and the small host 0x5ffabd0 -- separate work, not pinned here.', 'Whether BlockCipher adds virtuals of its own: the D2 destructor restores the Configurable vtable 0x64d3430 directly.']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_CALLERS_EXACT = ['site\ttarget\tenclosing_fde\tnote', '0x5ff6ae1\t0x65052c0\t0x5ff6a00..0x5ff6c70\tsibling factory 0x5ff6a00 RegisterOptions (same map)', '0x5ff6e41\t0x65052c0\t0x5ff6d60..0x5ff70a7\tsibling factory 0x5ff6d60 RegisterOptions (same map)', '0x5ff7261\t0x65052c0\t0x5ff7120..0x5ff7419\tRegisterOptions site 1 (group ROT13BlockCipherOptions)', '0x5ff7367\t0x65052c0\t0x5ff7120..0x5ff7419\tRegisterOptions site 2 (group ROT13BlockCipherOptions)', '0x5ff7f9e\t0x65052c0\t0x5ff7c90..0x5ff8256\tinitializer insert into 0x65052c0 (key block_size)', '0x5ffacde\t0x65052c0\t0x5ffabd0..0x5ffae04\tsmall host 0x5ffabd0 RegisterOptions (same map)', '0x5ff6a6b\t0x64cfea0\t0x5ff6a00..0x5ff6c70\tsibling factory 0x5ff6a00 stores vtable 0x64cfea0', '0x5ff6e19\t0x64cfea0\t0x5ff6d60..0x5ff70a7\tsibling factory 0x5ff6d60 stores vtable 0x64cfea0', '0x5ff7209\t0x64cfea0\t0x5ff7120..0x5ff7419\tfactory stores vtable 0x64cfea0 (colon path)', '0x5ff7350\t0x64cfea0\t0x5ff7120..0x5ff7419\tfactory stores vtable 0x64cfea0 (no-colon path)', '0x5ffacc1\t0x64cfea0\t0x5ffabd0..0x5ffae04\tsmall host 0x5ffabd0 stores vtable 0x64cfea0', '0x5ff92b8\t0x5ff7120\t0x5ff88c0..0x5ff9c50\tregistry builder 0x5ff88c0 takes factory address (name ROT13)']

def callers_exact_mismatch(value):
    return None if list(value) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if callers_exact_mismatch((_packet / 'callers.tsv').read_text().splitlines()):
        raise SystemExit('callers.tsv exact mismatch')

def main() -> int:
    _exact_packet_check()
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import eh_frame_records
    from rot13_factory_115 import parse_block_size  # noqa: F401  (model import)

    data = BIN.read_bytes()
    secs = sections(data)
    ok = True

    ok &= check("artifact digest",
                hashlib.sha256(data).hexdigest() == DIGEST, DIGEST[:16])

    manifest = (HERE / "MANIFEST.sha256").read_text().splitlines()
    seen = set()
    for line in manifest:
        digest, _, name = line.partition("  ")
        path = HERE / name
        seen.add(name)
        ok &= check(f"manifest {name}",
                    path.is_file()
                    and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                    digest[:12])
    packet_files = sorted(
        p.name for p in HERE.iterdir()
        if p.is_file() and p.name != "MANIFEST.sha256")
    ok &= check("manifest covers all packet files",
                seen == set(packet_files),
                f"{len(seen)} listed, {len(packet_files)} present")

    # Excerpts byte-identical to fresh objdump (repo-relative path).
    import export_excerpts
    for name, (start, end) in export_excerpts.FUNCTIONS.items():
        fresh = subprocess.run(
            ["objdump", "-d", f"--start-address={start:#x}",
             f"--stop-address={end:#x}", "artifacts/node/115/hl-node"],
            cwd=ROOT, capture_output=True, text=True, check=True).stdout.replace("artifacts/node/115/hl-node", "work/hl-node-115.bin")
        stored = (HERE / f"fn-{name}.objdump.txt").read_text()
        ok &= check(f"excerpt fn-{name}", fresh == stored)

    # FDEs.
    _, frames = eh_frame_records(data)
    fdes = {(f["start"], f["end"]) for f in frames}
    for line in (HERE / "frames.txt").read_text().splitlines()[1:]:
        _, s, e = line.split("\t")
        ok &= check(f"FDE {s}..{e}",
                    (int(s, 16), int(e, 16)) in fdes)

    # Raw-binary spot bytes.
    spots = {
        0x5FF7120: bytes.fromhex("f30f1efa"),
        0x5FF7129: bytes.fromhex("be3a000000"),
        0x5FF71BA: bytes.fromhex("e831ad1d00"),
        0x5FF7209: bytes.fromhex("488d05908c4d00"),
        0x5FF7246: bytes.fromhex("48b9724f7074696f6e73"),
        0x5FF7261: bytes.fromhex("488d0d58e05000"),
        0x5FF7279: bytes.fromhex("e8622a0a00"),
        0x5FF735A: bytes.fromhex("48c7432020000000"),
        0x5FF7377: bytes.fromhex("e864290a00"),
        0x5FEF994: bytes.fromhex("488d053b8e45fa"),
        0x5FEF9C0: bytes.fromhex("80040a0d"),
        0x5FF7D53: bytes.fromhex("48894598"),
        0x5FF7D61: bytes.fromhex("c745a000040000"),
        0x5FF7FC4: bytes.fromhex("e8e785d4ff"),
        0x61D15E7: bytes.fromhex("e884032200"),
        0x458F68: bytes.fromhex("1600000001000000"),
    }
    for va, want in spots.items():
        got = read_va(data, secs, va, len(want))
        ok &= check(f"spot bytes {va:#x}", got == want, got.hex())

    # Literals.
    for va, want in (
            (0x453E50, b"ROT13BlockCipher"),
            (0x443890, b"ROT13BlockCipherOptions"),
            (0x4487D6, b"ROT13"),
            (0x43A5F7, b"block_size"),
            (0x4453A1, b"provider"),
            (0x439496, b"cipher")):
        got = read_va(data, secs, va, len(want))
        ok &= check(f"literal {va:#x} {want!r}", got == want)

    # Lea census (same scan as census.py).
    import census as census_mod
    refs = census_mod.scan_lea_refs(
        data, [0x65052C0, 0x64CFEA0, 0x5FF7120, 0x6505300, 0x6505280])
    ok &= check("lea map 0x65052c0",
                sorted(refs[0x65052C0]) == sorted(census_mod.EXPECTED_LEA_MAP))
    ok &= check("lea vtable 0x64cfea0",
                sorted(refs[0x64CFEA0]) == sorted(census_mod.EXPECTED_LEA_VTABLE))
    ok &= check("lea factory 0x5ff7120",
                sorted(refs[0x5FF7120]) == sorted(census_mod.EXPECTED_LEA_FACTORY))

    # Semantic-only records: no per-instruction mnemonic list.
    records = json.loads((HERE / "records.json").read_text())
    blob = json.dumps(records)
    ok &= check("records semantic-only",
                '"mnemonic"' not in blob and '"instructions"' not in blob
                and '"opcodes"' not in blob)
    ok &= check("records full digest",
                records["artifact_sha256"] == DIGEST
                and len(records["artifact_sha256"]) == 64)

    # Model tests.
    suite = unittest.defaultTestLoader.discover(
        str(ROOT / "tests"), pattern="test_rot13_factory_115.py")
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=0).run(suite)
    ok &= check("model tests", result.wasSuccessful(),
                f"{result.testsRun} run, {len(result.failures)} failures, "
                f"{len(result.errors)} errors")

    print(f"\n{sum(1 for _, p, _ in CHECKS if p)}/{len(CHECKS)} checks passed")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
