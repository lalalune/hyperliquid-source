# RE-006 #3915 linked cancellation after failed replacement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `59fce53986abe3c889f46f47910df70238def7ca`. Component `orderbook`.
Does one owned child list explain both user-passing conventions and all
cleanup paths in the four upper-address wrappers?

## Evidence

These four .text ELF VA ranges were uncompared in the registry on the
base commit. The [failed replacement analysis](../RE-006-node115-modify-cancel-replace/README.md#failed-re-placement-the-removed-orders-linked-oids-are-cancelled-with-reason-2)
identifies a 0xb8-byte copy after the lookup tag check. The new comparison
rechecks the call instructions from both modify FDEs, each complete wrapper,
and each tree's recursive and removal calls against #115.

| Call site | Wrapper FDE (exclusive end) | User | Tree | Removal |
|---|---|---|---|---|
| 0x555ea27 | 0x58ed660..0x58ed795 | copy | 0x58e06e0 | 0x58e1f40 |
| 0x555e1f0 | 0x58ed7a0..0x58ed8be | borrow | 0x58e0280 | 0x58e2a80 |
| 0x555fe80 | 0x58ed8c0..0x58ed9de | borrow | 0x58e0fa0 | 0x58e36c0 |
| 0x55606b7 | 0x58ed9e0..0x58edb15 | copy | 0x58e0b40 | 0x58e1400 |

All four load capacity, pointer and length at +0x30, +0x38 and +0x40.
The copied form loads a dword and 16 bytes from the user per iteration
(e.g. 0x58ed6b9..0x58ed6c9). The borrowed form forwards the same pointer
(0x58ed7ec). Both pass reason 2 in R9D. Normal and exceptional exits release
capacity times eight bytes before testing the signed word at +0x58 and
releasing capacity times 32 bytes from +0x60 when positive.

## Implementation and comparison

`linked.rs` moves the child Vec out of the record and iterates its slice.
A consuming iterator first produced a different loop (288 bytes for the
borrowed form). Borrowing directly from the record emitted an out-of-line
drop on unwind. The separate local reproduces both inlined cleanup paths.
The optional Vec, opaque fields and context references are layout projections.
The two tree callbacks only model call boundaries and possible unwind.
The allocator declaration models the prefixed jemalloc ABI for static
archive compilation. Tests use the system allocator. No helper, allocator
or unwind implementation receives credit.

`bodies.bin` contains the two unlinked Rust sections once each. The four
FDEs have 1,102/1,190 raw equal bytes, zero raw-equal bodies and 1,078/1,078
equal non-relocation bytes. `records.json` retains raw difference offsets,
all RELA records and ordered destinations. Only the seven four-byte RELA
fields per body are excluded from the non-relocation metric. Their zero
source placeholders are preserved. Each target displacement is separately
decoded and checked against the pinned tree FDE, sdallocx GOT slot
(RELATIVE to 0x635de30) or resume PLT stub (JUMP_SLOT for _Unwind_Resume).
Controls flip an opcode and each operand, substitute the same-ABI sibling
tree and omit one relocation for each body.

## Reproduce

From the repository root with Rust 1.95.0 and Python, pyelftools and Capstone
versions in [offline.log](offline.log), run

```sh
d=research/work-items/RE-006-i3915-linked-cancel-wrappers
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier runs two fresh `cargo +1.95.0 rustc --offline --locked --release
--lib -- -Csave-temps` builds with ThinLTO, opt-level 3 and overflow checks
off. The one-time `--register` option also checked for overlaps before writing.
Replay checks the entire live registry for competing intervals. No captured
code runs. The orderbook denominator and identity gate remain open. Next,
recover the recursive tree bodies and verify reason propagation into removal.
