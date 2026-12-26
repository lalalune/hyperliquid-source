"""Static replay for the paired vote support default in Linux node #115."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sequence_proof", HERE.parent / "RE-001-i3906-a-sequenced-entry/verify.py")
shared = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shared)
Image, check, digest = shared.Image, shared.check, shared.digest
START, END = 0x2421da0, 0x2421f3f
COPY, DQ, BT, MSG, LOC = 0x64df508, 0x24ba4d0, 0x26d93a0, 0x5ee15f, 0x642faf0
DEST = [COPY, DQ, COPY, BT, MSG, LOC, shared.SLOT]
FIELDS = [(143, 9), (208, 4), (241, 9), (257, 4), (393, 2), (400, 2), (411, 9)]
ID = "node115-foundation-a-vote-support-2421da0"
SHARD = "research/byte-windows/foundation-a-vote-support.json"
IMPORT = "memcpy@GLIBC_2.14"


def copy_slot(path):
    lines = subprocess.check_output(["readelf", "-rW", path], text=True).splitlines()
    matches = [line.split() for line in lines if "R_X86_64_GLOB_DAT" in line and IMPORT in line]
    check(len(matches) == 1 and matches[0][4:] == [IMPORT, "+", "0"], "memcpy version/addend")
    return int(matches[0][0], 16)


def addresses(body, pc):
    check(len(body) == 415, "entry extent")
    return [shared.destination(body, pc, i) for i, _ in FIELDS]


def check_caller(node):
    # The returned pointer is kept in r15. The address arm passes r15+32.
    for site, callee in [(0x28b146a, 0x2dbb700), (0x28b1477, START),
                         (0x28b14d4, 0x2dc6e60), (0x28b1505, 0x2dc4330)]:
        code = node.read(site, 5, ".text")
        check(code[0] == 0xe8 and shared.destination(code, site, 1) == callee, "caller edge")
        check(callee in node.fdes, "caller destination")
    for pc, instruction in [(0x28b147c, "4989c7"), (0x28b14c8, "498d7f20"), (0x28b14fa, "4c89ff")]:
        expected = bytes.fromhex(instruction)
        check(node.read(pc, len(expected), ".text") == expected, "caller support offset")


def check_helpers(node):
    # Compare against compiler excerpts in the original callee packets only.
    for pc, folder, name in [(DQ, "foundation-vecdeque-insert-variants", "windows.json"),
                             (BT, "alt-vote-maps", "records.json")]:
        packet = HERE.parent / ("RE-001-node115-" + folder)
        row, = [r for r in json.loads((packet / name).read_text())["records"] if r["start"] == pc]
        start = row["source_offset"]
        code = (packet / "bodies.bin").read_bytes()[start:start + row["end"] - pc]
        check(digest(code) == row["source_body_sha256"], "helper excerpt")
        check(digest(node.body(pc)) == row["target_body_sha256"], "helper body")
        check(shared.compare(code, node.body(pc), row["relocations"])["relocation_qualified"],
              "helper comparison")


def verify_node(node, body, row, slot):
    check((row["start"], row["end"]) == (START, END) and END < 0x4000000, "extent")
    check(row["relocations"] == shared.masks(FIELDS), "relocations")
    target = node.body(START)
    check(slot == COPY and row["import"] == IMPORT, "memcpy slot")
    check(addresses(target, START) == row["target_destinations"] == DEST, "node references")
    check(addresses(body, row["source_va"]) == row["source_destinations"], "source references")
    shared.check_data(node, MSG, LOC, shared.SLOT, shared.PANIC)
    check_caller(node)
    check(digest(node.cfi(START)) == row["cfi_sha256"], "CFI")
    check(row["callee_sha256"] == {hex(pc): digest(node.body(pc)) for pc in (DQ, BT, shared.PANIC)},
          "callee bodies")
    stats = shared.compare(body, target, row["relocations"])
    check(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 387, "code mismatch")
    check(stats == row["comparison"] and digest(body) == row["source_body_sha256"]
          and digest(target) == row["target_body_sha256"], "evidence")


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    print(version)
    work = ROOT / "work" / "foundation-a"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        cwd = Path(tmp)
        for file in ("Cargo.lock", "Cargo.toml", "main.rs"):
            shutil.copy(HERE / file, cwd)
        shutil.copy(shared.BASE / "vote_support.rs", cwd)
        key = (HERE.parent / "RE-001-node115-alt-vote-ordering/src/action.rs").read_text()
        (cwd / "action.rs").write_text(key.replace("crate::l1_map::L1Map", "crate::ordered::L1Map"))
        source = shared.project().replace("    pub fn or_default(", "    #[inline(never)]\n    pub fn or_default(")
        (cwd / shared.PATH).parent.mkdir(parents=True)
        (cwd / shared.PATH).write_text(source)
        target = "x86_64-unknown-linux-gnu"
        out = work / "foundation-a-vote-target"
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target", target, "-j4", "--", "-C", "link-arg=-Wl,--emit-relocs"],
                       cwd=cwd, env=dict(os.environ, CARGO_TARGET_DIR=str(out)), check=True)
        elf = out / target / "release/entry-probe"
        linked = Image(elf)
        symbols = subprocess.check_output(["nm", "-SC", elf], text=True).splitlines()
        pc, = [int(s.split()[0], 16) for s in symbols if s.endswith("entry::Entry<K,V>::or_default")]
        check(linked.fields(pc) == FIELDS, "linked relocations")
        body = linked.body(pc)
        refs = addresses(body, pc)
        slot = copy_slot(elf)
        check(refs[:4] == [slot, linked.symbols[shared.DQ], slot, linked.symbols[shared.BT]], "calls")
        shared.check_data(linked, *refs[4:], linked.symbols[shared.EXPECT])
        return linked, pc, body, refs


EXPECTED_OFFLINE_LOG_EXACT = ['CARGO_HOME initialized empty. Dependencies from repository vendor paths.', 'warning: unexpected `cfg` condition value: `mipsel`', '  --> ./src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs:48:5', '   |', '48 |     target_arch = "mipsel",', '   |     ^^^^^^^^^^^^^^--------', '   |                   |', '   |                   help: there is a expected value with a similar name: `"mips64"`', '   |', '   = note: expected values for `target_arch` are: `aarch64`, `amdgpu`, `arm`, `arm64ec`, `avr`, `bpf`, `csky`, `hexagon`, `loongarch32`, `loongarch64`, `m68k`, `mips`, `mips32r6`, `mips64`, `mips64r6`, `msp430`, `nvptx64`, `powerpc`, `powerpc64`, `riscv32`, `riscv64`, `s390x`, `sparc`, `sparc64`, `wasm32`, `wasm64`, `x86`, `x86_64`, and `xtensa`', '   = note: see <https://doc.rust-lang.org/nightly/rustc/check-cfg/cargo-specifics.html> for more information about checking conditional configuration', '   = note: `#[warn(unexpected_cfgs)]` on by default', '', 'warning: unexpected `cfg` condition value: `powerpc64le`', '  --> ./src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/src/lib.rs:57:5', '   |', '57 |     target_arch = "powerpc64le",', '   |     ^^^^^^^^^^^^^^-------------', '   |                   |', '   |                   help: there is a expected value with a similar name: `"powerpc64"`', '   |', '   = note: expected values for `target_arch` are: `aarch64`, `amdgpu`, `arm`, `arm64ec`, `avr`, `bpf`, `csky`, `hexagon`, `loongarch32`, `loongarch64`, `m68k`, `mips`, `mips32r6`, `mips64`, `mips64r6`, `msp430`, `nvptx64`, `powerpc`, `powerpc64`, `riscv32`, `riscv64`, `s390x`, `sparc`, `sparc64`, `wasm32`, `wasm64`, `x86`, `x86_64`, and `xtensa`', '   = note: see <https://doc.rust-lang.org/nightly/rustc/check-cfg/cargo-specifics.html> for more information about checking conditional configuration', '', 'warning: `tikv-jemallocator` (lib) generated 2 warnings', '   Compiling entry-probe v0.1.0 (./work/foundation-a/<temporary>)', '    Finished `release` profile [optimized] target(s) in 7.87s', 'rustc 1.95.0 (59807616e 2026-04-14)', '#115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x2421da0..0x2421f3f 415 B, 389 raw equal', '387/387 outside seven references, CFI and four caller edges checked. No helper credit.', 'test_caller_edges_and_layout (tests.test_foundation_a_vote_support_115.VoteSupport.test_caller_edges_and_layout) ... ok', 'test_every_source_byte_and_extent (tests.test_foundation_a_vote_support_115.VoteSupport.test_every_source_byte_and_extent) ... ok', 'test_exact_fde_and_registry (tests.test_foundation_a_vote_support_115.VoteSupport.test_exact_fde_and_registry) ... ok', 'test_mutated_bindings_and_mask (tests.test_foundation_a_vote_support_115.VoteSupport.test_mutated_bindings_and_mask) ... ok', 'test_different_literal_and_callee (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_different_literal_and_callee) ... ok', 'test_each_byte_including_all_displacements (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_each_byte_including_all_displacements) ... ok', 'test_extent_unwind_and_bindings (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_extent_unwind_and_bindings) ... ok', 'test_registered_source_and_fde (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_registered_source_and_fde) ... ok', 'test_target_retargeting (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_target_retargeting) ... ok', '', '----------------------------------------------------------------------', 'Ran 9 tests in 1.384s', '', 'OK', 'test vote_support::tests::support_is_created_once_and_keeps_voter_types_separate ... ok', 'node115-base 243 passed, 0 failed', 'byte_window_overlaps.py exited 0 with no output']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = ROOT / "artifacts/node/115/hl-node"
    node = Image(path, True)
    linked, pc, body, refs = build()
    check_helpers(node)
    panic = linked.symbols[shared.EXPECT]
    check(shared.compare(linked.body(panic), node.body(shared.PANIC),
                         shared.masks(linked.fields(panic)))["relocation_qualified"], "expect_failed")
    row = dict(start=START, end=END, source_offset=0, source_va=pc, source_body_sha256=digest(body),
               source_destinations=refs, source_got_pointee=panic, target_destinations=DEST,
               target_body_sha256=digest(node.body(START)), cfi_sha256=digest(linked.cfi(pc)),
               callee_sha256={hex(a): digest(node.body(a)) for a in (DQ, BT, shared.PANIC)},
               relocations=shared.masks(FIELDS),
               comparison=shared.compare(body, node.body(START), shared.masks(FIELDS)))
    row["import"] = IMPORT
    verify_node(node, body, row, copy_slot(path))
    doc = dict(target_sha256=shared.SHA, component="foundation", identity=False,
               total_function_windows=None, records=[row])
    for name, data in [("body.bin", body), ("records.json", (json.dumps(doc, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            check(data == (HERE / name).read_bytes(), "changed " + name)
    print(f"#115 {shared.SHA} {START:#x}..{END:#x} 415 B, {row['comparison']['raw_equal_bytes']} raw equal")
    print("387/387 outside seven references, CFI and four caller edges checked. No helper credit.")


if __name__ == "__main__":
    main()
