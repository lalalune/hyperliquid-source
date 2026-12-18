# RE-006 #3915 • which primary orders reach the cancellation ID vector?

Component `orderbook`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8a98202ef3`. Static ELF VA analysis and independent MIT Rust.
The earlier [per-user cancellation model](../RE-006-i3915-book-user-cancel/book.rs)
passes selected IDs through a callback. Here the primary-only path can
be followed through that boundary to the actual collection.

## Observations

Only **0x5b84420..0x5b845ec** is compared, one complete .eh_frame
extent in .text. The four users share this one collector. Capstone checks
the following direct edges from the beginning of each containing FDE.

| Per-user starts | Selector (+0x171 call in user) | Zero-flag branch, call at selector +0xbd | Call to measured collector |
|---|---|---|---|
| 0x58f43e0, 0x58f49a0 | 0x59130b0 | 0x5346fe0 | 0x5347022 |
| 0x58f40f0, 0x58f46b0 | 0x5913270 | 0x5346be0 | 0x5346c22 |

ECX zero branches to selector +0x63. The measured code advances via
0x51343f0, uses the returned pointer's first qword as an unsigned index
and reads a slab pointer from iterator +0x48. It skips index >= length
at slab +16, reads the base at +8, multiplies by 0x110 and skips tag 2
at row +0. The byte at +0xc0 is compared with 1 for the first accepted
element and with 0 on subsequent iterations. The qword at +0xf0 is
appended. The first allocation requests 32 bytes, capacity four. The
empty vector at 0x5b84578 has words (0,8,0). Growth calls 0x5963a10,
cleanup uses capacity times eight and resumes unwinding.

## Interpretation and comparison

[selection.rs](selection.rs) projects the row with an opaque tag, a
boolean exclusion flag and an inferred order ID. Only boolean encodings
0 and 1 are modeled. A BTreeSet of indices matches the traversal ABI.
Concrete collection types, the business meaning of the flag and the other
row fields are unresolved. The measured Vec specialization precedes the
outer set construction. It does not establish deduplication or sorting
by itself. The nonzero-flag branch reads an additional collection and
has no identity claim here.

[verify.py](verify.py) uses the MIT build and ELF checks from
[the state-drop packet](../RE-006-i3915-user-state-drop/verify.py).
Two fresh Rust 1.95.0 ThinLTO builds emit the same STT_FUNC and seven
RELA fields. The build uses the locked release profile, PIE, save-temps
and `-Cllvm-args=-inline-threshold=80` to keep iterator advancement out
of line. A larger probe with both branches under the default threshold
gave 905 bytes and inlined advancement. The threshold is a local build
choice. No original compiler option is asserted.

The unplaced body matches 436/460 bytes and every byte outside RELA.
Placement computes S+A-P, A = -4. Two PLT32 iterator sites use the
independent calls at 0x5b71313 and 0x5b714d3, and reserve uses 0x5b71638.
The ELF's unique GOT RELATIVE slots for registered malloc, sdallocx
and handle_error supply GOTPCREL. The remaining PLT32 uses the dynamic
_Unwind_Resume stub. No displacement comes from the measured body.
[windows.json](windows.json) records every raw difference, object symbol,
destination, caller and digest. **460/460 placed bytes equal, no masks**.
Controls reject one VA shift, six destination shifts, eleven bit flips
(including the ends and every field), a missing field and a wrong type.
Tests cover empty input, out-of-range indices, exclusions before and after
the first hit, both ID extremes, growth and duplicates. They exercise the
Rust implementation only.

## Unwind comparison

Two PC32 relocations with zero addends bind the object FDE to this
function section and its own exception table. The linked FDE at
0x13c1950 is 84 bytes. The object FDE is 88. After the 21-byte header
and augmentation, all 63 target bytes match. The object has four more
zero DW_CFA_nop bytes. The verifier requires those exact zeros and
retains the entire object instruction stream. It also compares all 28
bytes of the exception table against 0x3f8d64. Two additional controls
corrupt the unwind tail and the exception table independently. This
covers neither the CIE/personality binding nor whole-section layout.

## Reproduce

Linux x86-64, from repository root. Tool versions and results in [offline.log](offline.log).

```sh
d=research/work-items/RE-006-i3915-slab-id-collection
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml" --target-dir work/tests2
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial registration uses `--write` and the existing orderbook FDE
registrar. No gate change. Helper bodies, whole unwind sections, data and
vtable identity and the complete selector remain open. Next reproduce
0x5b712f0, checking the chained 224-byte secondary rows separately.
