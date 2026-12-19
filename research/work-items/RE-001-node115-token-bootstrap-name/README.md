# RE-001 #3929 · First-token name and allocator bindings

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared, reference 2911f2cf6a. Can the existing name producer match
both helper identities with the node allocator?

## Evidence

ELF VAs. The [token policy](../RE-001-i3914-l1-shared-rebuild-token-policy)
recovered the first-token branch and compared a system-allocator build
of first_token_name. Its compiler reference was malloc. Its non-LTO
77-byte mismatch remains in that packet. No prior comparison is changed.

At 0x3c48d27 in 0x3c48b40..0x3c49212 the caller passes RSP+0xa0
through slot 0x64e9668. R_X86_64_RELATIVE resolves it to 0x421b150.
The caller then retrieves the first two result words and compares
both decimal fields with 8. The complete 0x421b150..0x421b192 FDE
requests four bytes, stores USDC, and returns capacity 4, the pointer
and length 4. A null result takes the failure call with 1 and 4.

## Implementation and comparison

[build.sh](build.sh) selects the existing MIT function verbatim from
src/node115-token-id/name-gate/src/policy.rs and retains it by address.
The global allocator comes from the locked tikv-jemallocator 0.6.0
dependency. [census.json](census.json) includes the complete compiler
input, ELF caller context, body hashes and operand evidence.

| GOTPCREL at | Slot | ELF destination | Compiler symbol | Existing helper bytes rechecked |
|---|---|---|---|---|
| +11 | 0x64df480 | 0x6355830 | _rjem_malloc | 194 |
| +62 | 0x64df498 | 0x141e264 | alloc::raw_vec::handle_error | 21 |

Both RELATIVE targets agree with the complete registered bodies in
[jemalloc](../RE-002-node115-jemalloc-source-link) and
[reserve growth](../RE-001-node115-reserve-growth). No duplicate helper
credit. The two independent probe builds yield an identical object.
One relocation-qualified function, zero entirely raw-equal, 58/66 raw,
58/58 outside the two four-byte fields with addend -4. CIE and CFI
agree. No LSDA. The checker rejects a shifted start and one bit flipped
at every byte including the literal. A redirected displacement fails
its destination check even when the masked comparison passes.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e). ThinLTO,
16 units, overflow checks, no-op linker. Static only. Neither the
captured node nor the probe runs.

```bash
p=research/work-items/RE-001-node115-token-bootstrap-name
bash "$p/build.sh" work/token-a
bash "$p/build.sh" work/token-b
python3 -B "$p/census.py" work/token-a work/token-b >work/token.log
cmp "$p/offline.log" work/token.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration append --write to the census command and --register
to register.py before make catalogue. No recursive allocator, linked
image, whole registration policy or gate claim. The caller's canonical
owner lookup at 0x3cc6780 remains a separate question.
