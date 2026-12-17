# RE-011 #3922 storage-key cleanup on Linux x86-64 #115

Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Test base fb902e17b6a05d0b0f6a9669987d044804705360 plus this change.
Component evm-rpc, src/node115-storage-key-builder/owned.rs. Which temporary
buffers does the adapter own at each exceptional edge?

## Observations

Original ELF VAs. The seed catalogue supplies no address. The indexed lead
was checked by parsing .eh_frame FDEs 0x125b218 and 0x125b038 directly.
The 301-byte caller starts at 0x3d48700 and calls 0x3d47d20 at 0x3d48716.
The 411-byte builder ends at 0x3d47ebb exclusive. Its FDE points at the
language-specific data area (LSDA) 0x304df8. See offline.txt for bytes,
decoded disassembly, relative half-open ranges, tool versions and hashes.

* The two-part call at 0x3d47e20 to 0x3d9e820 is covered by [238,261)
  relative to the builder. Action zero and pad +346 select 0x3d47e7a,
  passing rsp+24 to 0x3d54580 before the resume call.
* The null branch at 0x3d47da3 leads to the size-52 failure block.
  Its call at 0x3d47e64 lies in [314,330) with pad +367 at 0x3d47e8f.
  The pad checks [rsp+8], skipping the free on zero. Otherwise it uses
  [rsp] and [rsp+8] at the call through 0x64df4a0 and resumes.
* Both 16-row frame tables give equal CFA and saved-register rules at
  all 106 mapped instruction starts. Twelve of fourteen calls have the
  same mapped LSDA disposition, including both cleanup pads. The target
  omits [261,314), containing normal frees 0x3d47e32 and 0x3d47e42.
  The build explicitly covers these with pad zero. Four versus five
  records remain distinct. Redirecting concat to the other valid pad
  (ULEB da 02 to ef 02) parses successfully and fails the route check.

## Reconstruction and limits

The original no_std unit depends on core and alloc. Its original suffix
function and one-allocation build_storage_key express output bytes only.
The new encode_storage_key uses an owned prefix and suffix with array
concat, reading limbs by reference. We infer two-Vec drop on
concat unwind and prefix-only cleanup on suffix failure. SlotKey models
observed field offsets. No original type names or ABI are asserted.
Five tests exercise 258 frozen keys plus six spare-capacity boundaries.
An initial edit to lib.rs failed make verify because RE-011-node115-storage-key-suffix pins its digest. The final adapter is a separate module compiled by tests/owned.rs and the probe, outside the exported library API.
No allocator fault or target execution was attempted.

candidate.rs includes that actual unit as a module and retains a second
concat user to reproduce out-of-line codegen. The verifier reuses the MIT
RE-011-i3922-evm-rpc-rebuild-storage-key check.py build and CFG comparison,
and checks all 14 RELA records and destinations against comparison.json.
The RE-009-i3910-storage-key-builders-wave1 shim models call shape via libc.
Rust 1.95.0 edition 2024 -O overflow-checks=yes, ThinLTO, one CGU, save-temps.
Only four-byte relocation operands and successor-checked local branch
displacements are normalized. The inverted js/jns at +21 and moved error
block use the prior mapping. The linked probe supplies CFI and LSDA after
checking non-call bytes and call widths against the relocatable section.

The initial by-value limb version differed at source +0x5e versus target
+0x65. Borrowing matches the prior 415-byte probe under its mapping.
Earlier layout trials on the prior probe yielded 427 bytes without LTO,
399 disabling block placement, 424 with ext-TSP and 438 at opt-level=s.
No new registerable window. Raw identity, allocator implementation,
personality behavior, runtime prefix and RPC integration remain open.
Next investigate the two uncovered free sites under the target personality.

## Replay from repository root

    make doctor
    make verify
    p=research/work-items/RE-011-node115-part-evm-rpc-07-proof
    python3 "$p/verify.py" > work/07-replay.txt
    diff -u "$p/offline.txt" work/07-replay.txt
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    m=src/node115-storage-key-builder/Cargo.toml
    cargo +1.95.0 test --offline --locked -j2 --manifest-path "$m"
    cargo +1.95.0 test --offline --locked -j2 --release --manifest-path "$m"
    cargo +1.95.0 fmt --manifest-path "$m" --check
    cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$m" --all-targets -- -D warnings

rust.txt records release stdout. Full suite and catalogue review remain with integration.
