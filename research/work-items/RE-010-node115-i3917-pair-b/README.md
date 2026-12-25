# RE-010-node115-i3917-pair-b · Withdrawal cleanup metadata

Component `bridge`, issue #3917. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and references at `c46f43fc0e5afb0a7209083e0039c82aabd73194`, which
contains local main `772049a10d1925b4c925109b0d0f71f8fe8ca642`.
The checkout lists 323 bridge windows and 327,626 bytes. Its
[unwind ledger](../RE-002-node115-unwind-comparison/open.tsv#L1265) lists
`44d83f0` as `not-built`. [Batch 2](../RE-011-node115-bridge-identity-batch-2/)
already matched the wrapper's code. Does that Rust implementation reproduce
the cleanup ranges and frame program as well?

## Evidence

**Yes, with a following frame in the object.** The two fresh builds agree
byte for byte within each configuration. [Raw records](records.json) give
both configurations, target bytes, differing offsets, RELA tuples, seven
call instructions and five decoded call-site rows. All addresses are ELF
VAs, ranges half open. The three metadata VAs below also equal file offsets.

| Record | VA | Equal before placement | Equal after placement |
| --- | --- | ---: | ---: |
| Shared zPLR CIE | `0x103d604` | 28/32 | 32/32 |
| Withdrawal FDE | `0x12a6fdc` | 49/60 | 60/60 |
| Exception table including alignment | `0x33c1e8` | 40/40 | 40/40 |

The header entry at `0xc3e744` identifies the FDE for
`0x44d83f0..0x44d8583` (file offset `0x44d73f0`). The call at
`0x2c3f2c6` reaches it via RELATIVE slot `0x64e7ba8`. The next physical
FDE at `0x12a7018` points to `0x33c210`, bounding 37 decoded LSDA bytes
plus three alignment zeros. No LSDA byte or call-frame instruction is masked.

* The call at `0x44d8509` through `0x64df6a0` falls in
  `0x44d84ea..0x44d850f`. Its cleanup pad `0x44d8568` saves RAX, passes
  stack +64 and calls `0x44e0810`, also the drop slot at `0x648c5f8`.
* That call at `0x44d8570` falls in `0x44d856b..0x44d8575`. Action 1
  selects filter −1 and pad `0x44d857d` through slot `0x64df4c0`.
  The normal return from drop instead reaches `0x44d8578` and `0x63f0a50`.
* The other three rows have no local pad. This includes the balance
  diagnostic at `0x44d8524` and Once call at `0x44d855d`. The compiled
  symbols support interpreting the two protected edges as unwrap-error
  destruction and panic during cleanup. No rollback behavior follows.

## Implementation and comparison

[build.sh](build.sh) compiles the locked local [bridge crate](../../../src/bridge/)
and [batch 1 probe](../RE-011-node115-bridge-identity-batch-1/probe.rs).
The unchanged standalone probe puts `withdraw` last, yielding a **64-byte**
FDE. The repository comparator reports `padding` and exits 1. Its length
word and four extra terminal DW_CFA_nop bytes differ after placement.
[with_caller.rs](with_caller.rs) compiles the same probe with a caller
owning a vector, so another cleanup FDE follows. Rust emits 60 bytes
without trimming. This is a layout experiment. The caller is synthetic
and earns no code credit. Both reproduce the same 403 compiler bytes
and all 403 placed bytes using batch 2's 17 bindings.

[verify.py](verify.py) checks the three object PC32 references and the
DW.ref 64-bit relocation to `rust_eh_personality`. The unique target
RELATIVE slot `0x64efa28` names the registered 1,439-byte body at
`0x5cad7b0`, rechecked in full. Given the observed layout, replay computes
the CIE +19 displacement to that slot, FDE +4 backward CIE distance,
+8 displacement to the wrapper and +17 displacement to its table.
All four fields are four bytes. No target bytes are copied into the
candidate. The exact comparison covers 132/132 bytes, including the shared
CIE. The canonical unwind digest is `7d1af78e1ddeb24f` for one equal
record. The repository's `validate_unwind_record` accepts this digest
with 60 FDE bytes and 37 LSDA bytes in memory, as shown at the end of
the validation log. The shared CIE and alignment do not add unique coverage.

## Reproduce

Run at repository root on Linux x86-64. Python 3.14.10, GNU binutils
2.47, cargo and rustc 1.95.0 (59807616e, LLVM 22.1.2) were used.
The build is offline, one job, two target directories under the ignored
worker path. The object flags are edition 2021, rlib, PIE, opt-level 3,
overflow checks enabled, one codegen unit and emit=obj. No linking or
execution of the probes or captured node. Whole-object hashes may depend
on checkout paths. The comparison uses the selected compiler records.

```sh
set -eo pipefail
p=research/work-items/RE-010-node115-i3917-pair-b
w=work/i3917-pair-b
sha256sum artifacts/node/115/hl-node
bash "$p/build.sh"
python3 -B "$p/verify.py" | cmp - "$p/records.json"
python3 -B -O "$p/verify.py" | cmp - "$p/records.json"
python3 -B tools/unwind_compare_115.py "$w/first/probe.o" withdraw 0x44d83f0 || test "$?" -eq 1
python3 -B tools/unwind_compare_115.py "$w/first/with_caller.o" withdraw 0x44d83f0
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Offline validation log](validation.log) includes input hashes, build
warning, both comparison results, CFI and call bytes. Normal and optimized
Python replays agree. The verifier rejects a bit flip at each of 132
metadata byte positions and a substitution of the sibling's valid LSDA
relocation with unchanged text. The standalone padding mismatch remains
recorded. Repository-wide checks belong to the coordinator. Live PR state
was unavailable offline. No shared registry or gate changed.

The layout is conditional on known addresses. Original object ordering,
the concrete error type, helper equivalence and whole-component identity
remain open. Next compare the unwind record of the drop target
`0x44e0810` against a compiled destructor with the observed error layout.
