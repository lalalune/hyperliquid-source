# RE-010 · SystemSpotSend in both timed routers

Issue #3924, action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `694c076891` plus the [shared receipt cleanup packet](../RE-010-node115-dispatch-high-spot-send-drop/).
All addresses are linked VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: The [earlier transfer comparison](../RE-010-node115-gated-transfer-handler/)
left these handlers open with 61 differences. Disabling LLVM branch
folding preserves the fallthrough that selects the default account
before the slow Once path. This is a comparison setting. The original
compiler invocation is unknown. Ordinary folding reproduces the 611-byte
negative control with 61 differences outside the relocation fields.

| Copy | Complete FDE | Router call | Wrapper call | Map offset | Transfer | Raw |
| --- | --- | --- | --- | --- | --- | --- |
| Timed | 0x5869130..0x5869393 | 0x55fa599 | 0x5519ec9 | 0x968 | 0x54e9610 | 569/611 |
| Recording | 0x5868ec0..0x5869123 | 0x55fb669 | 0x54f8ea9 | 0x14d8 | 0x54e6510 | 566/611 |

The handler copies a 20-byte key before lookup. It forces the lazy
default even on a hit. It reads class at row +0x3c. Class 4 with state
bit 0 clear at +0x7b8 returns 0x18a before checking the request.
An index at or beyond the length at +0xb8 returns 0xfa with the index.
An amount at or above u64::MAX / 20 returns 0x154 with the amount.
Otherwise a 200-byte transfer carries both addresses, token, amount and
fixed tags. It passes to the layout-specific continuation.

Success word 0x1a2 conditionally releases the receipt allocation and
returns tag 14. On failure a caller other than twenty 0x22 bytes triggers
0x4200d90 with zero and the caller address. The original error returns
under tag 15. An unwind from that path releases the result through
0x5946430 before resuming.

Test results: Two fresh dependency builds and independent links for each
layout. Each matches 559/559 bytes outside 13 verified fields. Each
single-byte low-bit change fails, and changing only the transfer call
to the sibling destination fails even though its field is masked.

Runtime logs: [Replay](offline.log), [records](records.json), [timed
body](timed.hex) and [recording body](recording.hex). Bytes are the
unmodified linked symbols. Neither captured code nor the probes ran.

## Implementation and bindings

[send.rs](send.rs) adapts the repository's MIT gated-transfer probe,
adding the inlined lookup and lazy path. [ext.rs](ext.rs) uses the
[RE-004 open-order layout](../RE-004-node115-open-order-row/).
The two links select different state layouts and separately named
transfer functions. Lookup, transfer, error destruction and the
system-account operation have opaque ABI boundaries.

* Five PLT32 calls bind lookup, the selected transfer, system-account
  operation, result drop and _Unwind_Resume. The latter uses a checked
  JUMP_SLOT in each ELF. Other direct fields must resolve to the right
  rebuilt symbol by both S+A+4 and branch decoding.
* Four GOTPCREL fields reach the lazy row, Once::call, _rjem_sdallocx
  and panic_in_cleanup. Each slot must resolve through RELATIVE to the
  expected symbol or node address. The 72-byte lazy storage and the
  initializer agree with RE-004's independently compiled constructor.
* Four PC32 fields reach the closure table, once.rs Location at 219:20,
  and the two reads at offsets 0 and 16 of the same address constant.
  The verifier checks the table header and both closure pointers,
  source path, coordinates and all 20 literal bytes.

The target lacks .rela.text. Its instruction kinds and signed destinations
are checked directly along with surviving dynamic relocations. The
original static relocation names remain unknown. No callee, initializer
or closure earns additional coverage. Full callee semantics, unwind
metadata and whole-component identity remain open.

## Reproduce from repository root

Use Linux x86-64 rustc 1.95.0 (59807616e), Python 3.12, pyelftools 0.33,
GNU readelf 2.42 and C build tools for the vendored jemalloc source.
The verifier builds the receipt packet's locked dependencies offline in
empty Cargo homes. The Rust probe uses 16 CGUs, ThinLTO, opt-level 3,
overflow checks and --emit-relocs with --no-relax. The linker omits debug
sections because the native dependency records temporary build directories.
Before this setting the two runs had identical function bytes and
relocation records but different ELF hashes.

```sh
python3 research/work-items/RE-010-node115-dispatch-high-system-spot-send/verify.py
python3 -m unittest tests/test_action_dispatch_high_system_spot_send_115.py
```

Next trace which receipt fields the two transfer continuations populate.
