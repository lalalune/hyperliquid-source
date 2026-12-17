# RE-015 node 115: base file_mod_time_tracker constructor 0x57d25e0 (relocation-qualified match)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: **foundation** (base crate, base/src/file_mod_time_tracker.rs). Found on the constants-p01 work list (issue 3909);
the owner map in RE-001-node115-constants-window-owners puts this code in base, not constants.

## Observed (records.json, recomputed by verify.py from the node)

- FDE 0x57d25e0..0x57d27c8 (488 B). Its only caller seen so far is 0x57d2200, the load-or-default path that carries the
  Location base/src/file_mod_time_tracker.rs and the template "could not load file, using default value. Error: ".
- Argument 2 is a String passed by pointer; the three words are loaded into registers at entry. Argument 3 is passed through
  to the direct call of 0x50dbcb0 (read then decode by extension, IP-config reader closures).
- Calls GOT -> 0x15027d0 (whole-second modification time), then 0x50dbcb0; Err of the value result is word 0 == 2.
- Forces the build-mode LazyLock (state 0x64f01d8, cell 0x64f01c0, Once vtable 0x63fe250 -> 0x1568980) and discards it.
- Success stores: value (9 words) at +0x00, path at +0x48, f64 5.0 at +0x60, dword 0 at +0x68, qword 0 at +0x78,
  12-byte timestamp at +0x80. The landing pad drops the value through 0x57e2bd0 (frees a 4-byte-element Vec at +0x10,
  then a BTreeSet with 4-byte keys at +0x28 through 0x5249e80), calls panic_in_cleanup on a nested unwind, then frees path.

## Rebuild (harness/, verify.py --build; offline.log)

harness/base/src/file_mod_time_tracker.rs load_ip_config, rustc 1.95.0, opt-level 3, thin LTO, codegen-units 1,
overflow checks, base as a library crate called from a bin crate, linked with --emit-relocs.
Result: 488/488 B long, **450 B raw-equal, every differing byte inside the 13 linker-emitted .rela.text fields**
(relocation-qualified). Equal operands: the three build-mode statics, the Once closure vtable, the std Location, the Once
call and the _Unwind_Resume PLT stub. The timestamp, loader, value drop and allocator callees are stand-ins and differ.

Two source details decide the shape (found in scratch builds; those negative results are not part of offline.log):
- "let path = path;" at the top. Without it the String stays behind the argument pointer and is copied at the end
  (123 vs 110 instructions).
- The function must be a public non-generic function in the crate that owns the build-mode static. A private generic
  becomes internal (no sret return in rax), and a public generic exports the static so it is reached through the GOT.

## Inferred

- The value type holds an Option<u64>-like word pair, Vec<Ipv4Addr>, BTreeSet<Ipv4Addr> and one more word; the names are ours.
- The tracker struct fields follow RE-015-node115-node-config-watcher (path, value, interval_secs, last_check, reloads, mtime).

## Unknown

- The real names of the value type and its last word; whether the node source is a generic instance or a concrete function.

## Reproduce

    python3 verify.py --check      (no compiler: recompute records.json from the node and ours.*)
    python3 verify.py --build      (cargo +1.95.0, rebuilds ours.bin / ours.json)
