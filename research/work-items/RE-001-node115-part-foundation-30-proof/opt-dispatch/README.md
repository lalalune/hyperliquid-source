# RE-001 #3906 Foundation named option dispatch

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ccb2f49e1489530cd54358b7302d8d3346eaed5c paired the spin name
with a handler but left the caller and parent unresolved. This packet
binds all 65 opt keys to the existing native jemalloc handler windows.

## Evidence

offline.log contains ELF VAs, both complete caller and lookup disassemblies,
79 raw records (root, 13 children, 65 options), 158 raw R_X86_64_RELATIVE
entries, key bytes, handler FDE headers, extents, hashes and catalogue IDs.
FDE offsets in route rows are relative to .eh_frame. No load bias applied.

After initialization [0x63a88a0,0x63a8984) passes root 0x64da4c0,
seven index slots and a result pointer at 0x63a891c. The named branch of
[0x636e340,0x636e817) uses strchr for the dot, strlen then strncmp for
equal-length keys. The count and child base are at +16 and +24. Each
40-byte child has a name at +8 and a handler at +32. 0x636e5be saves
the index. 0x636e6ae rejects a suffix on a leaf. The caller rejects
missing handlers at 0x63a8936 and calls through rax at 0x63a8952.

Root slot 6 at 0x64da5f0 has children at 0x64de2e0. Slot 22 at
0x64de650 gives opt.mutex_max_spin, handler 0x6370d10. The index vector
and its length arrive in rsi and rdx. Input rdx, rcx, r8 and r9 are
saved to rbp, r12, r13 and r14 then forwarded as rcx, r8, r9 and the
stack argument. This binds the output, size and two write arguments
of src/node115-billion-remainder/lib.rs read_spin_limit.

## Reproduce

Run from root with Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32.
The second replay checks the connected Rust projection with rustc
1.95.0 edition 2021 -O. Both diffs were empty. No captured code runs.

```sh
set -eo pipefail
export PYTHONPATH=work/i39libs
p=research/work-items/RE-001-node115-part-foundation-30-proof
for i in opt-dispatch spin-readback; do
  python3 -B $p/$i/replay.py | diff $p/$i/offline.log -
done
(cd $p/opt-dispatch && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

65/65 routed handlers have distinct starts, matching target FDE extents
and SHA-256 in existing raw-equal catalogue rows. The symbol stem for
prof_time_resolution is prof_time_res. Three swapped destination pairs
failed the key-to-label check, including two pairs of byte-identical
ten-byte bodies. The bounded static name projection accepted 130 forms
and rejected 390 malformed forms. These are projection controls only.

No new code-byte comparison, masks, two-build result, data identity
claim, registration or gate. The catalogue labels are existing evidence.
The reconstructed side still needs a linked table comparison. Initialization,
indexed children and other namespaces are excluded. Next check whether
the numeric lookup caller resolves the same 65 routes and how it treats
an incomplete index vector.
