# revm-context-interface JournalEntry::revert in node #115 (local-dynamic TLS)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3918
(evm-p01 part list). Dependency code (revm 41.0.0, vendored-crates), registered under evm like the other revm
packets (RE-002-i11389-revm-foldhash-journal). Static comparison only. No gate change.

## Result

The complete FDE 0x5be3400..0x5be3b49 (1,865 bytes) matches outside its relocation fields after the linker
LD-to-LE TLS relaxation is applied to the compiled body: 1,665 bytes raw-equal, the rest in 59 four-byte relocation
fields. Registered: 2 windows, 2,054 bytes (component evm, dependency vendored-crates); 0x5be3340 replaces an earlier window.

| Start | End | Bytes | Raw-equal | Function |
|---|---|---:|---:|---|
| 0x5be3400 | 0x5be3b49 | 1,865 | 1,665 | revm-context-interface 41.0.0 <JournalEntry as JournalEntryTr>::revert |
| 0x5be3340 | 0x5be33fd | 189 | 174 | revm-state 41.0.0 TransientStorage::remove_value (replaces node115-evm-cache-storage-5be3340) |

The same build also gives 0x5be3340, the TransientStorage arm callee of revert, outside its 4 relocation fields
(189 bytes, 174 raw-equal). That extent was registered as node115-evm-cache-storage-5be3340, a first-party
clean-room body of RE-011-node115-evm-identity-batch-8 labelled as a revm CacheState::storage foldhash lookup. The
compiled upstream body shows the label names other code (revm-state TransientStorage::remove_value, a published
crate), so this packet now registers the compiled body as node115-revm-transient-remove-value-5be3340 (dependency
vendored-crates) and the old window is removed from research/byte-windows/fp-evm.json. The batch-8 packet files are
unchanged; its hand-written body for that extent is no longer a registry source. Net new bytes: 0 (same extent,
re-attributed, not new credit).

## What the code is

Observed in the node: a jump table at 0x942248 over the JournalEntry variants; fifteen
panic Locations (lines 319 to 431) in z_vendor/revm-context-interface/src/journaled_state/entry.rs; thirteen direct calls to
the hashbrown HashMap::get_mut instance at 0x5be2230 and two to the one at 0x5be2350 (both registered hashbrown
windows); HashMap::insert 0x5be1fd0 and rustc_entry 0x5be1e70; the foldhash GlobalSeed::init_slow GOT slot
0x64e22e8 (value 0x1770b40). The foldhash per-hasher seed thread-local is reached with data16 data16 data16 mov
rax, fs:0 followed by [rcx-0x578] loads and stores: the local-dynamic sequence (lea rdi, x@tlsld; call
__tls_get_addr) as rewritten by the linker for an executable. #115 has 18 such sites (this function, rayon-core
and tokio task code; see RE-002-node115-tokio-harness-link, which reproduced them from a cdylib build).

Inferred: unmodified revm-context-interface 41.0.0 source; the TLS form shows that this codegen unit was compiled as
position-independent code without the PIE level, unlike most of #115.

## Build recipe

harness/ is the locked harness of RE-002-i11389-revm-foldhash-journal (lib_revm and bin_revm, unchanged sources)
plus a third member revert_cdylib: a cdylib that installs tikv-jemallocator and calls lib_revm::exercise_all.
rustc 1.95.0, opt-level 3, overflow checks, thin LTO, CARGO_INCREMENTAL=0, RUSTFLAGS=-C save-temps (to read the
post-LTO objects). Build devices, not claims about node source:

- The cdylib crate type. It gives local-dynamic TLS for the foldhash thread-local. The same harness linked as a
  PIE executable (bin_revm) gives a 1,854-byte body with local-exec fs: accesses instead; exe-control.sh records
  both (offline.log).
- exercise_all drives many revm entry points so that codegen-unit placement and inlining follow the earlier packet.

## Comparison

verify.py extracts the function and its relocations from the post-LTO object, then applies the x86-64 psABI LD-to-LE
relaxation: the 12 bytes lea rdi,[rip+x@tlsld] (48 8d 3d, R_X86_64_TLSLD) plus call __tls_get_addr (e8, PLT32) become
66 66 66 64 48 8b 04 25 00 00 00 00, and both relocations are dropped; the two R_X86_64_DTPOFF32 fields become
TPOFF32 fields (kind 23, relaxed_from recorded). compiled.bin is the object body as compiled; body.bin is the
relaxed body that the registry window points at. tools/byte_progress.compare masks the remaining fields. Within the
body every relocation symbol binds one target value and distinct symbols distinct values; both TLS fields bind -0x578.
Controls: flipped byte, truncated body, shifted target, missing relocation, split binding, the unrelaxed body and a
second TLS symbol are all rejected.

## Limits

- Relocation fields are masked; the jump table entries at 0x942248 and the Location records are bound, not compared.
- The TPOFF value -0x578 is bound but not derived from a PT_TLS layout.
- Owner: revm-context-interface (MIT, REVM-INTERPRETER-LICENSE-MIT from the earlier packet), dependency vendored-crates.
  Probe and scripts are MIT.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. The build fetches the crates pinned in harness/Cargo.lock. No captured
code runs.

    p=research/work-items/RE-002-node115-revm-journal-entry-revert
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py"
    python3 "$p/verify.py" --rebuild
    bash "$p/exe-control.sh" "$TMPDIR/exe"
    python3 -m unittest tests/test_revm_journal_entry_revert_115.py -v

offline.log holds the raw output of exe-control.sh, the target TLS site and the rebuild.
