"""Recompile the owned-vector L1Map insertion without executing either ELF."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / "research/work-items"
SPEC = importlib.util.spec_from_file_location(
    "sequence_proof", PACKETS / "RE-001-i3906-a-sequenced-entry/verify.py")
shared = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shared)
Image, check, digest = shared.Image, shared.check, shared.digest
START, END = 0x3ce37d0, 0x3ce39c8
ENTRY, TREE, RING = 0x3cd2170, 0x3707410, 0x4547d00
LOOKUP_DROP, REPLACE_DROP = 0x3cef090, 0x3f1dbf0
CLEANUP, CLEANUP_SLOT, RESUME = 0x1680cab, 0x64df4c0, 0x63f0a50
PERSONALITY, PERSONALITY_SLOT = 0x5cad7b0, 0x64efa28
BOUNDS = [shared.MESSAGE, shared.LOCATION, shared.SLOT]
DEST = [ENTRY, TREE, RING, *BOUNDS, *BOUNDS, LOOKUP_DROP, CLEANUP_SLOT,
        REPLACE_DROP, RESUME, CLEANUP_SLOT]
FIELDS = [(26, 4), (201, 4), (365, 4), (409, 2), (416, 2), (427, 9), (434, 2),
          (441, 2), (452, 9), (465, 4), (473, 9), (486, 4), (494, 4), (500, 9)]
ID = "node115-foundation-a-vector-insert-3ce37d0"
SHARD = "research/byte-windows/foundation-a-vector-insert.json"
PREFIX = "vector_insert_probe::l1_map::L1Map<K,V>::"
DROP = "core::ptr::drop_in_place<alloc::vec::Vec<vector_insert_probe::Item>>"
TRIPLE = "x86_64-unknown-linux-gnu"


def refs(body, pc, fields=FIELDS):
    return [shared.destination(body, pc, i) for i, _ in fields]


def unwind_import(image, pc):
    stub = image.read(pc, 6, ".plt")
    check(stub[:2] == b"\xff\x25", "PLT jump")
    slot = shared.destination(stub, pc, 2)
    index, = [info >> 32 for va, info, _ in image.rela(".rela.plt")
              if va == slot and info & 0xffffffff == 7]
    sym = image.sections[".dynsym"]["address"] + index * 24
    offset = int.from_bytes(image.read(sym, 4, ".dynsym"), "little")
    addr = image.sections[".dynstr"]["address"] + offset
    check(image.read(addr, 15, ".dynstr") == b"_Unwind_Resume\0", "unwind import")
    return slot


def unwind(image, pc):
    f = image.fdes[pc]
    cie = image.read(f["cie"], 32, ".eh_frame")
    check(cie[9:14] == b"zPLR\0" and cie[18] == 0x9b, "CIE")
    slot = f["cie"] + 19 + struct.unpack_from("<i", cie, 19)[0]
    fde = image.read(f["fde"], 68, ".eh_frame")
    check(int.from_bytes(fde[:4], "little") == 64 and fde[16] == 4, "CFI extent")
    # ff 9b (omitted LPStart, indirect pc-relative type table), offset 37.
    table = image.read(f["lsda"], 40, ".gcc_except_table")
    check(table[:5] == bytes.fromhex("ff9b250121"), "LSDA extent")
    return dict(cie=(cie[:19] + cie[23:]).hex(), cfi=fde[21:].hex(), lsda=table.hex(),
                personality_slot=slot, personality=image.relative[slot])


def bindings(image, dest, panic, cleanup):
    for base in (3, 6):
        shared.check_data(image, *dest[base:base+3], panic)
    for i in (10, 13):
        image.read(dest[i], 8, ".got")
        check(image.relative.get(dest[i]) == cleanup, "panic_in_cleanup GOT")
    check(dest[9] != dest[11], "merged drop paths")
    return dict(expect_failed=panic, panic_in_cleanup=cleanup, resume_slot=unwind_import(image, dest[12]))


def target_info(node):
    body = node.body(START)
    check(len(body) == END - START and END <= 0x4000000, "target extent")
    check(refs(body, START) == DEST, "target references")
    data = bindings(node, DEST, shared.PANIC, CLEANUP)
    frame = unwind(node, START)
    check((frame["personality_slot"], frame["personality"]) == (PERSONALITY_SLOT, PERSONALITY),
          "personality binding")
    helpers = [ENTRY, TREE, RING, LOOKUP_DROP, REPLACE_DROP, shared.PANIC, CLEANUP, PERSONALITY]
    return dict(target_body_sha256=digest(body), target_destinations=DEST, target_bindings=data,
                target_unwind=frame, callee_sha256={hex(a): digest(node.body(a)) for a in helpers})


def verify_node(node, body, row):
    check((row["start"], row["end"], len(body)) == (START, END, END - START), "extent")
    check(row["relocations"] == shared.masks(FIELDS), "relocations")
    for key, value in target_info(node).items():
        check(row[key] == value, key)
    check(refs(body, row["source_va"]) == row["source_destinations"], "source references")
    check(row["source_destinations"][9] != row["source_destinations"][11], "merged drop paths")
    for key in ("cie", "cfi", "lsda"):
        check(row["source_unwind"][key] == row["target_unwind"][key], key)
    stats = shared.compare(body, node.body(START), row["relocations"])
    check(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 448, "code")
    check(row["comparison"] == stats and row["source_body_sha256"] == digest(body), "source evidence")


def stage(cwd):
    for name in ("Cargo.toml", "Cargo.lock", "lib.rs"):
        shutil.copy(HERE / name, cwd)
    base = cwd / "base/src"
    folder = base / "l1_map"
    folder.mkdir(parents=True)
    shutil.copy(HERE / "main.rs", base)
    previous = PACKETS / "RE-001-node115-foundation-l1map-insert-calls/src/l1_map"
    entry, module = (previous / "entry.rs").read_bytes(), (previous / "mod.rs").read_bytes()
    check(digest(entry) == "191503544d42525302d37d2820749a38573755af22a6c5cce854c2417823a0db", "entry")
    check(digest(module) == "c5139333d05ff5ee3105bee69a43a206484865da4c20404fa52b491a76431054", "module")
    (folder / "entry.rs").write_bytes(entry)
    source = (shared.BASE / "l1_map.rs").read_text()
    insert = source[source.index("    pub fn insert(&mut self, key"):source.index("    /// Node #115 0x2dcd040")]
    check(insert in module.decode(), "integrated insertion changed")
    (folder / "mod.rs").write_text(module.decode().replace(insert, "    #[inline(never)]\n" + insert))


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    print(version)
    work = ROOT / "work/foundation-a"
    work.mkdir(parents=True, exist_ok=True)
    out = work / "foundation-a-vector-target"
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        cwd = Path(tmp)
        stage(cwd)
        for features in ([], ["--features", "upstream"]):
            subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "vector-insert-probe", "--offline",
                            "--locked", "--release", "--target", TRIPLE, "-j4", *features,
                            "--", "-C", "link-arg=-Wl,--emit-relocs"],
                           env=dict(os.environ, CARGO_TARGET_DIR=str(out)), cwd=cwd, check=True)
            elf = out / TRIPLE / "release/vector-insert-probe"
            image = Image(elf)
            image.names = {int(parts[0], 16): parts[3] for line in
                           subprocess.check_output(["nm", "-SC", elf], text=True).splitlines()
                           if len(parts := line.split(maxsplit=3)) == 4}
            yield image


def symbol(image, name):
    va, = [va for va, s in image.names.items() if s == name]
    return va


def witness(node, target, image, pc):
    source, body = image.body(pc), node.body(target)
    masks = shared.masks(image.fields(pc))
    stats = shared.compare(source, body, masks)
    check(stats["relocation_qualified"], "helper " + hex(target))
    print(f"{target:#x} {len(body)} B helper witness {image.names[pc]}")
    return dict(source_va=pc, target_va=target, symbol=image.names[pc], source_sha256=digest(source),
                length=len(body), relocations=masks, raw_equal_bytes=stats["raw_equal_bytes"])


def rebuild(node, image, other):
    pc = symbol(image, PREFIX + "insert")
    body = image.body(pc)
    check(image.fields(pc) == FIELDS, "linked relocations")
    dest = refs(body, pc)
    panic = symbol(image, shared.EXPECT)
    cleanup = symbol(image, "core::panicking::panic_in_cleanup")
    data = bindings(image, dest, panic, cleanup)
    check([image.names[dest[i]] for i in (0, 1, 2, 9, 11)] ==
          [PREFIX + "entry", "alloc::collections::" + shared.BT, "alloc::collections::" + shared.DQ,
           DROP, DROP], "direct call symbols")
    frame = unwind(image, pc)
    check(frame["personality"] == symbol(image, "rust_eh_personality"), "source personality")
    helpers = [witness(node, DEST[i], image, dest[i]) for i in (0, 1, 9, 11)]
    for target, va in [(shared.PANIC, panic), (CLEANUP, cleanup), (PERSONALITY, frame["personality"])]:
        helpers.append(witness(node, target, image, va))
    # Both cleanup edges must walk the same element type and release via the same slot.
    for i in (9, 11):
        for elf, va in [(image, dest[i]), (node, DEST[i])]:
            drop, free, again, release, resume, fail = refs(elf.body(va), va, image.fields(dest[i]))
            check(drop == again and free == release, "vector cleanup")
            check(resume == (RESUME if elf is node else dest[12]), "resume")
            check(fail == (CLEANUP_SLOT if elf is node else dest[10]), "cleanup panic")
            if elf is node:
                check((drop, free, elf.relative[free]) == (0x3d85960, 0x64df4a0, 0x635de30), "node drop")
            else:
                check(elf.names[drop].endswith("as core::ops::drop::Drop>::drop")
                      and elf.names[elf.relative[free]] == "_rjem_sdallocx", "source drop")
    alt_pc = symbol(other, PREFIX + "insert")
    check(other.fields(alt_pc) == FIELDS, "upstream fields")
    ring = refs(other.body(alt_pc), alt_pc)[2]
    check(other.names[ring] == image.names[dest[2]], "deque symbol")
    deque = witness(node, RING, other, ring)
    local = image.body(dest[2])
    check(len(local) == 291 and local[41] == 0xe8, "local grow call")
    grow = shared.destination(local, dest[2], 42)
    for elf, va in [(node, RING), (other, ring)]:
        code = elf.body(va)
        check(code[41:43] == b"\xff\x15", "indirect grow")
        slot = shared.destination(code, va, 43)
        if elf is node:
            check((slot, elf.relative[slot]) == (0x64eac48, 0x4561720), "grow GOT")
        else:
            check(elf.names[elf.relative[slot]] == image.names[grow] and image.names[grow].endswith("::grow"),
                  "grow symbol")
    row = dict(start=START, end=END, source_offset=0, source_va=pc, source_body_sha256=digest(body),
               source_destinations=dest, source_bindings=data, source_unwind=frame, **target_info(node),
               relocations=shared.masks(FIELDS), comparison=shared.compare(body, node.body(START), shared.masks(FIELDS)),
               helpers=helpers, upstream_deque=deque, local_deque_length=len(local), local_grow=grow)
    verify_node(node, body, row)
    return row, body


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001-i3906-a-vector-insert / foundation #3906', 'python3 research/work-items/RE-001-i3906-a-vector-insert/verify.py', 'rustc 1.95.0 (59807616e 2026-04-14)', '0x3cd2170 1096 B helper witness vector_insert_probe::l1_map::L1Map<K,V>::entry', '0x3707410 387 B helper witness alloc::collections::btree::map::entry::VacantEntry<K,V,A>::insert_entry', '0x3cef090 194 B helper witness core::ptr::drop_in_place<alloc::vec::Vec<vector_insert_probe::Item>>', '0x3f1dbf0 194 B helper witness core::ptr::drop_in_place<alloc::vec::Vec<vector_insert_probe::Item>>', '0x1680bd0 52 B helper witness core::option::expect_failed', '0x1680cab 20 B helper witness core::panicking::panic_in_cleanup', '0x5cad7b0 1439 B helper witness rust_eh_personality', '0x4547d00 292 B helper witness alloc::collections::vec_deque::VecDeque<T,A>::insert_mut', '#115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x3ce37d0..0x3ce39c8 504 B, 453 raw equal', '448/448 outside 14 fields, CFI and LSDA agree. No helper credit.', 'python3 -m unittest -v tests/test_foundation_a_*py', 'test_comparison_order_and_literals (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_comparison_order_and_literals) ... ok', 'test_every_source_byte_and_extent (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_every_source_byte_and_extent) ... ok', 'test_exact_fde_and_registry (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_exact_fde_and_registry) ... ok', 'test_mutated_bindings_and_mask (tests.test_foundation_a_comparison_entry_115.ComparisonEntry.test_mutated_bindings_and_mask) ... ok', 'test_different_literal_and_callee (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_different_literal_and_callee) ... ok', 'test_each_byte_including_all_displacements (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_each_byte_including_all_displacements) ... ok', 'test_extent_unwind_and_bindings (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_extent_unwind_and_bindings) ... ok', 'test_registered_source_and_fde (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_registered_source_and_fde) ... ok', 'test_target_retargeting (tests.test_foundation_a_sequenced_entry_115.SequencedEntry.test_target_retargeting) ... ok', 'test_complete_fde_and_registry (tests.test_foundation_a_vector_insert_115.VectorInsert.test_complete_fde_and_registry) ... ok', 'test_every_source_byte_and_extent (tests.test_foundation_a_vector_insert_115.VectorInsert.test_every_source_byte_and_extent) ... ok', 'test_got_literals_plt_and_unwind (tests.test_foundation_a_vector_insert_115.VectorInsert.test_got_literals_plt_and_unwind) ... ok', 'test_reject_modified_record (tests.test_foundation_a_vector_insert_115.VectorInsert.test_reject_modified_record) ... ok', 'test_retargeting_and_collapsed_cleanup (tests.test_foundation_a_vector_insert_115.VectorInsert.test_retargeting_and_collapsed_cleanup) ... ok', 'test_caller_edges_and_layout (tests.test_foundation_a_vote_support_115.VoteSupport.test_caller_edges_and_layout) ... ok', 'test_every_source_byte_and_extent (tests.test_foundation_a_vote_support_115.VoteSupport.test_every_source_byte_and_extent) ... ok', 'test_exact_fde_and_registry (tests.test_foundation_a_vote_support_115.VoteSupport.test_exact_fde_and_registry) ... ok', 'test_mutated_bindings_and_mask (tests.test_foundation_a_vote_support_115.VoteSupport.test_mutated_bindings_and_mask) ... ok', '', '----------------------------------------------------------------------', 'Ran 18 tests in 2.085s', '', 'OK', 'cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml', 'test l1_map::tests::lazy_insert_reads_the_input_only_on_a_miss ... ok', 'test l1_map::tests::small_and_large_entry_operations_match ... ok', 'test l1_map::tests::insert_transfers_vector_ownership_across_promotion ... ok', 'node115-base: 247 passed, 0 failed', 'python3 tools/byte_window_overlaps.py exited 0 with no output before and after registration.']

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
    row, body = rebuild(node, *build())
    doc = dict(target_sha256=shared.SHA, component="foundation", total_function_windows=None,
               identity=False, records=[row])
    for name, content in [("body.bin", body), ("records.json", (json.dumps(doc, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(content)
        else:
            check((HERE / name).read_bytes() == content, name + " replay differs")
    print(f"#115 {shared.SHA} {START:#x}..{END:#x} 504 B, {row['comparison']['raw_equal_bytes']} raw equal")
    print("448/448 outside 14 fields, CFI and LSDA agree. No helper credit.")


if __name__ == "__main__":
    main()
