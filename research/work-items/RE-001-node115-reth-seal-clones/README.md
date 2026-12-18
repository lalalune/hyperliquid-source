# RE-001 #3929 · Sealing the genesis header and cloning hardfork objects

Linux x86-64 node #115 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 33bcdcf2be plus the adjacent account cleanup and Genesis probes.
Three S3 empty-attribution extents in the reth chain builder area.
Foundation allocation, vendored-crates dependency.

## Observed in the ELF

All addresses are VAs with exclusive ends. [records.json](records.json)
retains hashes, object offsets, raw differences, every relocation and
destination. The verifier checks full FDE extents, object symbol lengths,
the caller or both vtables, and dynamic relocation records.

* The chain builder 0x5bccf90 passes two stack addresses and calls
  [0x5bd43f0, 0x5bd4478) at 0x5bcd535. At 0x5bd4402 the GOT slot
  0x64df880 resolves to 0x1426dc0, registered as alloy-consensus
  Header::hash_slow. The result goes to a stack buffer. memcpy moves
  0x300 bytes into the result, then 32 hash bytes land at +0x309
  after a word of 2 and a byte of 1. On unwind the call at 0x5bd4467
  uses slot +32 of the vtable from header offset +64. The 28-byte
  exception table at 0x3fc9fc equals the object's full table.
* [0x5bd4490, 0x5bd44b9) and [0x5bd44c0, 0x5bd44e8) each load
  one value, allocate its size (8 and 1 respectively), store it,
  and dispatch to handle_alloc_error on null. Neither FDE has an LSDA.
  The callers are indirect. Each body occurs in two vtables, including
  as the +32 entry at 0x64be690 and 0x64be970 respectively. The
  +40 entries point back to the shorter tables. The +48 methods
  0x5bd4370 and 0x144dcd0 index two separate sets of 25 identical
  hardfork names (Frontier through Amsterdam). The first method
  dereferences a pointer before reading the tag. The second reads
  the tag directly. The verifier checks all 50 name strings and the
  tables' size and alignment fields. The latter table also appears in
  [the fee-history analysis](../RE-011-node115-fee-history-base-fee-params/).

## Inference and build

A 768-byte header stand-in containing bytes::Bytes at +64 and a populated
once_cell::sync::OnceCell of a 32-byte hash reproduces the first body.
The external Rust hash declaration is an unresolved call boundary. A
std::sync::OnceLock::from trial produced 335 bytes instead of 136.
The other bodies fit erased clone operations for a borrowed and owned
hardfork tag. The probe uses &u8 and u8. Without ThinLTO a library probe
retained the allocation shim and yielded 47 and 46 bytes respectively.

Linux x86-64, Rust/Cargo 1.95.0, GNU ar 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh) uses the
locked adjacent Genesis manifest for bytes 1.11.1 and tikv-jemallocator
0.6.0 and the repository's once_cell 1.21.4 source. The seal probe
is an rlib. The clone probe is built with ThinLTO and saved objects.
Only unlinked compiler sections are compared. No executable is run.

```sh
p=research/work-items/RE-001-node115-reth-seal-clones
for d in work/seal-a work/seal-b; do
  python3 -B "$p/check.py" --check "$d" >"$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record then --register in place of --check, followed by
make catalogue. The verifier shares the static checks in the adjacent
account cleanup packet.

## Results and limitations

Two builds agree on 3/3 relocation-qualified comparisons, 0/3 raw equal.
193/217 bytes match raw and 185/185 outside eight 4-byte GOTPCREL or
PLT32 fields with addend -4. All eight destinations checked, including
the resume PLT import, memcpy, allocator, error and cleanup slots.
Each body rejects a changed instruction, a redirected call and a
one-byte truncation. The log records these controls.

The header fields outside cleanup, concrete Rust types, exact crate
revisions, Bytes destructor target and complete CFI remain open. No
separate credit for any callee. No gate change. Next reconstruct how
the builder at 0x5bccf90 chooses the header before this call.
