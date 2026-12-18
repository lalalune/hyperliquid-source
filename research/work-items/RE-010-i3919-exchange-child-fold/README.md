# RE-010 #3919 | What happens to each child after the fallback check?

Exchange research allocation, rust-core dependency. Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6b78e5571a. MIT Rust probe. No gate requested.

## Evidence

ELF virtual addresses and exclusive ends. The checker verifies actual
FDEs, scans .text for E8/E9 rel32 candidates into each of four functions
and retains the call contexts. No additional direct candidates were
found. Indirect references remain possible.

| Caller | E8 sites | Destination |
| --- | --- | --- |
| 0x2c59960 | 0x2c5b334, 0x2c5b41a | 0x2c5fa80..0x2c607db |
| 0x2c5fa80 | 0x2c5ffdb | 0x27858c0..0x2785a06 |
| 0x27858c0 | 0x27858f6 | 0x23516a0..0x2351957 |
| 0x23516a0 | 0x23516cf, 0x235180c | 0x294e680..0x294e888 |

At 0x2c5ff80 the indirect call via 0x64e7dc8 resolves to 0x3675dd0.
Only tag 0x1a2 falls through 0x2c5ff96. The accepted fallback is saved
separately before the call on the range [RSI, RSI + 48 * R12).
The caller reads each returned pair and then the saved fallback starting
at 0x2c60055. This identifies a child list in the question path of
[OutcomeDeploy](../RE-010-node115-outcome-handlers/README.md).

At 0x294e69e the end pointer selects 0x8000000000000001. Otherwise
the cursor advances by 48 before either field is inspected. The lengths
at +16 and +40 control allocation and copying from +8 and +32. Empty
fields use pointer 1. The second clone precedes validation of the first
field, even if the first is oversized. Both paths at 0x294e74a and
0x294e7b8 accept 100 bytes. The second check at 0x294e77f accepts
lengths strictly below 3001. On failure, the first offending byte count
reaches +24 of the residual together with tag 0x158. The call at
0x294e7da drops a previous residual when its tag differs from 0x1a2.
The first output word is then 0x8000000000000000. Other words of this
error return are inactive. On success the first word is the first
String capacity, equal to its length.

## Implementation and comparison

The probe maps a borrowed slice through a clone of two wrapped Strings
and two ordered fallible checks. The carrier constrains the observed
tag, payload position and alignment. Other variants and the destructor
body are opaque. Two clean builds agree. One complete STT_FUNC matches
465/520 raw, 464/464 outside 14 four-byte fields, 520/520 after placement.
The object fields are zero with addend -4. Placement uses destination
minus field VA minus four. The direct links are observed bindings.
The GOT slots are checked against ELF relocations.

| Offsets | Kind | Binding |
| --- | --- | --- |
| 69, 171 | GOTPCREL | _rjem_malloc via 0x64df480 to 0x6355830 |
| 96, 198 | GOTPCREL | memcpy via GLOB_DAT 0x64df508 |
| 211, 274, 293, 328, 508 | GOTPCREL | _rjem_sdallocx via 0x64df4a0 to 0x635de30 |
| 347 | PLT32 | error destructor 0x29ec3c0 |
| 452, 466 | GOTPCREL | raw_vec handle_error via 0x64df498 to 0x141e264 |
| 486, 516 | PLT32 | _Unwind_Resume 0x63f0a50 |

The only other same-size FDE agreeing outside those fields, 0x543e780,
calls 0x5630000 at the destructor field. It earns no second window.
The 32-byte placed CIE agrees with the personality slot 0x64efa28
pointing to 0x5cad7b0. The 31-byte LSDA agrees, including landing pads
+472 for residual replacement and +490 for second allocation failure.
The placed FDE agrees excluding length and four extra object padding
bytes (84 vs 80). Moving any of the three frame addresses fails.
The checker rejects one bit flip per byte, all 14 symbol changes and
both one-byte extent changes. Lowering limits to 99 and 2999 changes
only +205, +258 and +315, reversing acceptance at both boundaries.

## Reproduce

From the repository root, Linux x86-64, Python 3.12, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2. The verifier uses the vote
fold packet's build and comparison routines and the MIT allocator
adapter. Release opt-level 3, overflow checks, 16 codegen units and
ThinLTO. Ignoring unresolved helper symbols permits static inspection.
No image is executed.

```sh
p=research/work-items/RE-010-i3919-exchange-child-fold
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" cargo +1.95.0 rustc -j 5 --quiet --release --offline --locked --manifest-path "$p/probe/Cargo.toml" -p exch --lib --target-dir work/child-fold -- -Csave-temps
python3 "$p/census.py" >work/child-fold.log
cmp "$p/offline.log" work/child-fold.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x294e680 --stop-address=0x294e888 artifacts/node/115/hl-node
```

census.json preserves raw target, negative and parent bytes, frames,
call sites and operands. bodies.bin contains the unplaced fold. No
vtable reference was observed. Helper bodies, final dynamic resolution,
source type names and complete registration remain open. The same
build's SpecFromIter at 730 bytes exceeds the 695-byte target. Next
resolve why 0x23516a0 separates the first pair's two unwind frees
while calling 0x22f9b50 on a later pair.
