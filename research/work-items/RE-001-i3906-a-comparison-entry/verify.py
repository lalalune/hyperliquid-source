"""Static replay of the lazy comparison entry in Linux x86-64 node #115."""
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
START, END = 0x3f17df0, 0x3f17f19
SLOT, RESOLVE, CMP = 0x64e6dc0, 0x3c43150, 0x38b5600
BT, DQ = 0x3711460, 0x4547310
DEST = [SLOT, CMP, BT, DQ, shared.MESSAGE, shared.LOCATION, shared.SLOT]
FIELDS = [(88, 9), (100, 4), (163, 4), (205, 4), (275, 2), (282, 2), (293, 9)]
ID = "node115-foundation-a-comparison-entry-3f17df0"
SHARD = "research/byte-windows/foundation-a-comparison-entry.json"
FOLDS = [(0x38b5831, 0x37c1b60), (0x38b58fe, 0x37c0890), (0x38b5920, 0x37c0bf0), (0x38b594a, 0x37c0de0)]


def addresses(code, pc):
    check(len(code) == END - START, "extent")
    return [shared.destination(code, pc, i) for i, _ in FIELDS]


def check_excerpt(node, row, data):
    pc, start = row["start"], row["source_offset"]
    src = data[start:start + row["end"] - pc]
    check(digest(src) == row["source_body_sha256"] and digest(node.body(pc)) == row["target_body_sha256"],
          "helper digest")
    check(shared.compare(src, node.body(pc), row["relocations"])["relocation_qualified"], "helper excerpt")


def check_helpers(node):
    # Only use the independent, unplaced objects for identification.
    packets = ROOT / "research/work-items"
    census = packets / "RE-002-node115-sysroot-residual-census"
    row, = [r for r in json.loads((census / "census.json").read_bytes())["records"] if r["start"] == DQ]
    check(row["demangled"].endswith("VecDeque<(char, bool)>>::insert_mut"), "layout representative")
    check_excerpt(node, row, (census / "bodies.bin").read_bytes())
    for name, addrs in [("resolver", [RESOLVE]), ("comparison", [dest for _, dest in FOLDS])]:
        path = packets / ("RE-007-node115-margin-" + name)
        rows = json.loads((path / "records.json").read_bytes())["records"]
        check([r["start"] for r in rows] == addrs, "margin bindings")
        for r in rows:
            check_excerpt(node, r, bytes.fromhex((path / "source.hex").read_text()))


def check_bindings(image, refs, resolve, panic):
    image.read(refs[0], 8, ".got")
    check(image.relative.get(refs[0]) == resolve, "resolver GOT")
    shared.check_data(image, *refs[4:], panic)


def verify_node(node, body, row):
    check((row["start"], row["end"]) == (START, END) and END < 0x4000000, "extent")
    check(row["relocations"] == shared.masks(FIELDS), "relocations")
    target = node.body(START)
    check(addresses(target, START) == row["target_destinations"] == DEST, "target references")
    check(addresses(body, row["source_va"]) == row["source_destinations"], "source references")
    check(row["target_got"] == [RESOLVE, shared.PANIC], "GOT")
    check_bindings(node, DEST, RESOLVE, shared.PANIC)
    for site, dest in FOLDS:
        call = node.read(site, 5, ".text")
        check(call[0] == 0xe8 and shared.destination(call, site, 1) == dest, "comparison fold")
    check(row["callee_sha256"] == {hex(pc): digest(node.body(pc)) for pc in (RESOLVE, CMP, BT, DQ, shared.PANIC)},
          "callee bodies")
    check(digest(node.cfi(START)) == row["cfi_sha256"], "CFI")
    stats = shared.compare(body, target, row["relocations"])
    check(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 269, "code mismatch")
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
        for file in ("Cargo.lock", "Cargo.toml", "lib.rs", "main.rs"):
            shutil.copy(HERE / file, cwd)
        shutil.copy(shared.BASE / "comparison_entry.rs", cwd)
        (cwd / shared.PATH).parent.mkdir(parents=True)
        (cwd / shared.PATH).write_text(shared.project())
        risk = ROOT / "src/clearinghouse/src"
        for name in ("margin_tiers", "margin_resolver", "margin_owned", "margin_user_state", "position_summary"):
            source = (risk / (name + ".rs")).read_text().replace("pub(crate)", "pub")
            (cwd / (name + ".rs")).write_text(source)
        source = (risk / "margin_comparison.rs").read_text()
        (cwd / "margin_comparison.rs").write_text(source.replace(
            "pub fn compare_leverage", "#[inline(never)]\npub fn compare_leverage"))
        target = "x86_64-unknown-linux-gnu"
        out = work / "foundation-a-comparison-target"
        for units in (1, 16):
            subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "entry-probe", "--release", "--offline",
                            "--locked", "--target", target, "-j4", "--", "-C", "link-arg=-Wl,--emit-relocs"],
                           cwd=cwd, env=dict(os.environ, CARGO_TARGET_DIR=str(out),
                                           CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units)), check=True)
            elf = out / target / "release/entry-probe"
            linked = Image(elf)
            symbols = subprocess.check_output(["nm", "-SC", elf], text=True).splitlines()
            for suffix in ("margin_resolver::resolve", "margin_comparison::compare_leverage"):
                linked.symbols[suffix], = [int(s.split()[0], 16) for s in symbols if s.endswith(suffix)]
            yield linked


EXPECTED_OFFLINE_LOG_EXACT = ['Offline rebuild with vendored dependencies and rustc +1.95.0. Two vendor cfg warnings per build (mipsel, powerpc64le).', 'rustc 1.95.0 (59807616e 2026-04-14)', '#115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x3f17df0..0x3f17f19 297 B, 271 raw equal', '269/269 outside seven references, CFI and four comparison folds checked. No helper credit.', 'test_comparison_order_and_literals (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_comparison_order_and_literals) ... ok', 'test_every_source_byte_and_extent (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_every_source_byte_and_extent) ... ok', 'test_exact_fde_and_registry (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_exact_fde_and_registry) ... ok', 'test_mutated_bindings_and_mask (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_mutated_bindings_and_mask) ... ok', 'test_different_literal_and_callee (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_different_literal_and_callee) ... ok', 'test_each_byte_including_all_displacements (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_each_byte_including_all_displacements) ... ok', 'test_extent_unwind_and_bindings (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_extent_unwind_and_bindings) ... ok', 'test_registered_source_and_fde (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_registered_source_and_fde) ... ok', 'test_target_retargeting (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_target_retargeting) ... ok', 'test_caller_edges_and_layout (tests.test_foundation_a_vote_support_115.VoteSupport.test_caller_edges_and_layout) ... ok', 'test_every_source_byte_and_extent (tests.test_foundation_a_vote_support_115.VoteSupport.test_every_source_byte_and_extent) ... ok', 'test_exact_fde_and_registry (tests.test_foundation_a_vote_support_115.VoteSupport.test_exact_fde_and_registry) ... ok', 'test_mutated_bindings_and_mask (tests.test_foundation_a_vote_support_115.VoteSupport.test_mutated_bindings_and_mask) ... ok', '', '----------------------------------------------------------------------', 'Ran 13 tests in 2.034s', '', 'OK', 'test comparison_entry::tests::compares_in_order_once_per_key_across_promotion ... ok', 'node115-base 246 passed, 0 failed', 'byte_window_overlaps.py exited 0 with no output before and after registration']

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
    node = Image(ROOT / "artifacts/node/115/hl-node", True)
    check_helpers(node)
    linked, other = build()
    pc = linked.symbols[shared.ENTRY]
    check(linked.fields(pc) == FIELDS, "linked relocations")
    body = linked.body(pc)
    refs = addresses(body, pc)
    resolve = linked.symbols["margin_resolver::resolve"]
    panic = linked.symbols[shared.EXPECT]
    check_bindings(linked, refs, resolve, panic)
    check(refs[1:4] == [linked.symbols["margin_comparison::compare_leverage"],
                        linked.symbols[shared.BT], linked.symbols[shared.DQ]], "direct calls")
    for image, symbol, dest in [(other, shared.BT, BT), (linked, shared.EXPECT, shared.PANIC)]:
        va = image.symbols[symbol]
        check(shared.compare(image.body(va), node.body(dest),
                             shared.masks(image.fields(va)))["relocation_qualified"], symbol)
    row = dict(start=START, end=END, source_offset=0, source_va=pc, source_body_sha256=digest(body),
               source_destinations=refs, source_got=[resolve, panic], target_destinations=DEST,
               target_got=[RESOLVE, shared.PANIC], target_body_sha256=digest(node.body(START)),
               cfi_sha256=digest(linked.cfi(pc)),
               callee_sha256={hex(a): digest(node.body(a)) for a in (RESOLVE, CMP, BT, DQ, shared.PANIC)},
               relocations=shared.masks(FIELDS),
               comparison=shared.compare(body, node.body(START), shared.masks(FIELDS)))
    verify_node(node, body, row)
    doc = dict(target_sha256=shared.SHA, component="foundation", identity=False,
               total_function_windows=None, records=[row])
    for name, data in [("body.bin", body), ("records.json", (json.dumps(doc, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            check(data == (HERE / name).read_bytes(), "changed " + name)
    print(f"#115 {shared.SHA} {START:#x}..{END:#x} 297 B, {row['comparison']['raw_equal_bytes']} raw equal")
    print("269/269 outside seven references, CFI and four comparison folds checked. No helper credit.")


if __name__ == "__main__":
    main()
