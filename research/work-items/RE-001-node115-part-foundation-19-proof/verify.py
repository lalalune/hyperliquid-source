"""Offline RE-001 #3906 command relocation replay, run from repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARG, NEW, CONVERT, DROP = 0x5c94bb0, 0x5c94cb0, 0x141e960, 0x5c75080


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(name, file, digest):
    data = (HERE.parent / ("RE-002-node115-thinlto-" + name) / file).read_bytes()
    check(sha(data) == digest, file)
    return data


def census(name, digest):
    return {r["start"]: r for r in json.loads(load(name, "census.json", digest))["records"]}


def linked(name, report, code):
    rows = json.loads(load(name, "linked-comparison.json", report))
    check(rows["target_sha256"] == TARGET, name)
    return rows["records"], load(name, "linked-code.bin", code)


def compiler_edges(directory, symbols):
    # Recover named references from a fresh std CGU. No process is launched
    # by the compiled Rust. Its allocator profile differs from the census.
    src = directory / "probe.rs"
    src.write_text('fn main(){let mut c=std::process::Command::new("x");'
                   'std::hint::black_box(c.arg("y"));}\n')
    subprocess.run(["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Clto=thin", "-Csave-temps", "probe.rs"], cwd=directory, check=True)
    obj, = directory.glob("*.std-*.rcgu.o.rcgu.o")
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        for va, symbol in symbols.items():
            rel = elf.get_section_by_name(".rela.text." + symbol)
            table = elf.get_section(rel["sh_link"])
            edges = []
            for r in rel.iter_relocations():
                s = table.get_symbol(r["r_info_sym"])
                name = s.name or elf.get_section(s["st_shndx"]).name.removeprefix(".text.")
                if "13spec_new_impl" in name or "12CStringArray" in name:
                    edges.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
            yield va, edges


def decode(va, body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, va)}
    check(sum(i.size for i in ins.values()) == len(body), "decode")
    branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    for i in branches:
        check(i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in ins,
              "branch outside instruction boundaries")
    print(f"FDE {va:#x}..{va+len(body):#x} instructions={len(ins)} branches={len(branches)}")
    return ins


def compare(actual, predicted):
    check(actual == predicted, "full body mismatch")


EXPECTED_TESTS_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'Python 3.12.3', '    Finished `release` profile [optimized] target(s) in 0.01s', '     Running unittests src/lib.rs (work/f19cargo/release/deps/node115_command_construction-bb476381feab9ff3)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running unittests src/probe.rs (work/f19cargo/release/deps/command_construction_probe-21d429db2868c49f)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/node115.rs (work/f19cargo/release/deps/node115-cdc3a9b983e8593e)', '', 'running 1 test', 'test classification_precedes_substitution_and_argv_tracks_growth ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_vectors.rs (work/f19cargo/release/deps/target_vectors-88480eafdd261346)', '', 'running 2 tests', 'test classifies_program_kind_before_nul_conversion ... ok', 'test push_argument_maintains_nul_terminated_argv_and_saw_nul_sticky_flag ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_command_construction', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_LOG_EXACT else 'tests.log'

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'unique R_X86_64_RELATIVE 0x64df718 -> 0x141e960', 'exact callee 0x141e960 bytes=378 _RNvXs0_NvMs_NtNtCslNYArtu3iFV_5alloc3ffi5c_strNtBa_7CString3newReNtB5_11SpecNewImpl13spec_new_impl', 'exact callee 0x5c75080 bytes=221 _RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtNtNtNtNtCsjrHSEGnQ3l9_3std3sys7process4unix6common13cstring_array12CStringArrayEBS_', 'fresh +0x18 _RNvXs_NvMs_NtNtCslNYArtu3iFV_5alloc3ffi5c_strNtB9_7CString3newRShNtB4_11SpecNewImpl13spec_new_impl census +0x18 type=9 S=0x64df718', 'FDE 0x5c94bb0..0x5c94ca2 instructions=70 branches=8', '0x5c94bc6 ff154cab8400 call qword ptr [rip + 0x84ab4c]', 'rejected corrupt displacement 0x5c94bc6', '0x5c94bb0 239 -> 242/242 sha256=86cc8b68520fc854466a58e000e9200a69ed40bbe3543441adbc6baece0907dd', 'fresh +0x11c _RNvXs_NvMs_NtNtCslNYArtu3iFV_5alloc3ffi5c_strNtB9_7CString3newRShNtB4_11SpecNewImpl13spec_new_impl census +0x11c type=9 S=0x64df718', 'fresh +0x317 _RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtNtNtNtNtCsjrHSEGnQ3l9_3std3sys7process4unix6common13cstring_array12CStringArrayEBS_ census +0x33c type=4 S=0x5c75080', 'FDE 0x5c94cb0..0x5c95025 instructions=208 branches=32', '0x5c94dca ff1548a98400 call qword ptr [rip + 0x84a948]', 'rejected corrupt displacement 0x5c94dca', '0x5c94feb e89000feff call 0x5c75080', 'rejected corrupt displacement 0x5c94feb', '0x5c94cb0 879 -> 885/885 sha256=8e3ebf27ac9da91dae38ba15c371aa34742561d6a1a5702010c2617bb874460f']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if tests_log_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
        raise AssertionError('tests.log exact mismatch')
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    path = Path("artifacts/node/115/hl-node")
    node = path.read_bytes()
    check(sha(node) == TARGET, "target")
    print("node115", TARGET, "capstone", cs.__version__)
    frames = {r["start"]: r["end"] for r in fde_extents(node)[1] if r["section"] == ".text"}
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        base = text["sh_addr"] - text["sh_offset"]
        rela = elf.get_section_by_name(".rela.dyn")
        slots = [off for off, info, add in struct.iter_unpack("<QQq", rela.data())
                 if info == 8 and add == CONVERT]
    slot, = slots
    print(f"unique R_X86_64_RELATIVE {slot:#x} -> {CONVERT:#x}")

    def target(va):
        return node[va-base:frames[va]-base]

    std = census("std-vendor-census", "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5")
    aliases = census("wave4-census", "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4")[CONVERT]
    imports, code = linked("import-link",
        "188b9d67891ffb61f92f40567f6ebeccd186a61cedfe00d2300af806d00592b9",
        "180ed36d7ab7b956f7f4cd20931647013f73e036081459d134064155713bd80f")
    names = {}
    for va in (CONVERT, DROP):
        row, = [r for r in imports if r["id"].endswith(f"-{va:x}")]
        start = row["offset"]
        body = code[start:start+row["length"]]
        compare(target(va), body)
        check(sha(body) == row["sha256"], "callee")
        names[va] = row["source_symbol"]
        print(f"exact callee {va:#x} bytes={len(body)} {names[va]}")
    check(names[CONVERT] in aliases["candidate_symbols"] and
          aliases["source_body_sha256"] == next(r["source_sha256"] for r in imports
                                                if r["source_symbol"] == names[CONVERT]), "alias")
    rows, code = linked("constant-references",
        "125cde0266eaad95914fa30e2f192850e18cea2e7c6220fb9b06714ce0980af3",
        "5492493a43deba55a00817f69427ad5ba000debb5c67cf932a4ac934cab77aab")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        edges = dict(compiler_edges(Path(tmp), {v: std[v]["symbol"] for v in (ARG, NEW)}))
    for va in (ARG, NEW):
        row, = [r for r in rows if r["start"] == va]
        check(row["end"] == frames[va] == std[va]["end"], "extent")
        pos = row["source_offset"]
        body = bytearray(code[pos:pos+frames[va]-va])
        check(sha(body) == row["source_body_sha256"], "prior")
        prior = bytes(body)
        for field, edge in zip(row["relocations"], edges[va], strict=True):
            off, kind, add, name = edge
            p = field["offset"]
            check(field in std[va]["relocations"] and field["kind"] == kind and
                  field["width"] == 4 and field["addend"] == add == -4 and
                  body[p:p+4] == bytes(4), "relocation")
            if kind == 9:
                check(name in aliases["candidate_symbols"] and off == p and
                      body[p-2:p] == b"\xff\x15", "conversion")
                dest = slot
            else:
                check(kind == 4 and va == NEW and name == names[DROP] and
                      body[p-1] == 0xe8 and
                      [r["offset"] for r in std[va]["relocations"] if r["kind"] == 4][0] == p,
                      "cleanup")
                dest = DROP
            struct.pack_into("<i", body, p, dest + add - (va+p))
            print(f"fresh +{off:#x} {name} census +{p:#x} type={kind} S={dest:#x}")
        actual = target(va)
        compare(actual, body)
        ins = decode(va, actual)
        for field in row["relocations"]:
            i = ins[va+field["offset"]-(2 if field["kind"] == 9 else 1)]
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
            corrupt = body.copy()
            corrupt[field["offset"]] ^= 1
            try:
                compare(actual, corrupt)
            except ValueError:
                print("rejected corrupt displacement", hex(i.address))
            else:
                raise ValueError("accepted wrong edge")
        before = sum(a == b for a, b in zip(actual, prior))
        check(before == row["after"], "baseline")
        print(f"{va:#x} {before} -> {len(body)}/{len(body)} sha256={sha(body)}")


if __name__ == "__main__":
    main()
