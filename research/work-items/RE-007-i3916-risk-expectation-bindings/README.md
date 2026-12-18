# RE-007 #3916: bind seven lower-half UserState diagnostic formatters

Target: Linux x86-64 Node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision: `ea35af179f`. All addresses below are ELF virtual addresses.
Component: risk; assigned slice: starts below `0x3800000`.

## Bounded question and result

The existing first-party census entries masked the literal displacement of these
seven 25-byte formatters. Can committed independent Rust reproduce them while
checking what each masked field actually selects?

Yes: two clean Rust 1.95.0 offline locked ThinLTO builds produce the same unlinked
25-byte function. In each target FDE, the sole PC32 relocation selects
`.rodata` `0x456830`, exactly the compiler's 16-byte `struct UserState` literal.
All 21 bytes outside the relocation field are equal. No target operand is copied
into the compiler body. This replaces evidence for **seven existing comparisons,
175 bytes**; it adds no windows or byte coverage and changes no acceptance gate.

| Complete target FDE | Pinned visitor vtable | Pinned decoder use site |
| --- | --- | --- |
| `0x2420ac0..0x2420ad9` | `0x6424bb0` | `0x1e803bd` |
| `0x2773ed0..0x2773ee9` | `0x6424790` | `0x1e5ccad` |
| `0x292cd10..0x292cd29` | `0x6424d70` | `0x1e90433` |
| `0x292d390..0x292d3a9` | `0x6425a90` | `0x1ef8014` |
| `0x2c7cd20..0x2c7cd39` | `0x6424ef0` | `0x1e9b4a1` |
| `0x2c7d0d0..0x2c7d0e9` | `0x6426ff0` | `0x1f960c9` |
| `0x36cd4b0..0x36cd4c9` | `0x6480fc0` | `0x4094a1f` |

`pins.json` records the exact use instruction and its containing FDE. The verifier
checks each descriptor's `(drop, size, align) = (0, 0, 1)` header and its
`R_X86_64_RELATIVE` method slot pointing to the exact formatter start. It checks
the decoder's seven-byte LEA separately from the formatter being compared.

## Observations, reconstruction and limits

Each target loads the output writer and its vtable from the formatter, fetches
writer method slot `+24`, sets a 16-byte literal slice, and tail-jumps to that
method. It neither reads its zero-sized `self` nor inspects formatting flags.
The independent `Display` implementation in `lib.rs` uses the ordinary Rust
`Formatter::write_str` interface to reproduce that body. The use of `Display`
in the harness is a build interface, not a claim that the original serde visitor
implemented that trait. The source does not reconstruct UserState fields.

The only compiler RELA is `{offset:14, width:4, kind:2, addend:-4}`. Its source
object and target `.rodata` contents are compared. Function pointers are checked
against actual FDE starts, not merely executable-section membership. The runtime
writer implementation is selected dynamically and is not reconstructed here.
No LSDA, whole-component vtable closure, decoder equivalence or whole-ELF claim
is made. Ownership is retained from the existing UserState census entries.
The Rust core formatting machinery is a dependency, not separately credited.

## Evidence

- Change types: non-ui.
- Test results: `offline.log` records two clean locked Rust 1.95.0 builds, two passing Rust tests and 22 rejected corruption controls. The tests exercise exact text, ignored padding/precision and propagation of a writer failure with one write. Those expectations follow the target's unconditional tail-call and register setup; they are not captured-node execution.
- Proof of change: `records.json` binds all seven formerly masked literal operands and pins the target vtables and decoder use sites. `body.bin` contains only the unplaced compiler output. `register.py` updates the existing seven IDs and retains their earlier comparisons as `prior_candidate`.
- Runtime logs: `offline.log` preserves raw compiler/target bytes, build commands, exact pointers and rejected controls. The captured binary was only read as data.

Replay from the repository root with Python 3.12, pyelftools 0.33, GNU binutils
2.42 and installed Rust 1.95.0. No third-party Cargo packages or network access
are needed.

```sh
python3 research/work-items/RE-007-i3916-risk-expectation-bindings/verify.py
CARGO_TARGET_DIR="$PWD/work/risk-expectation-tests" cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-i3916-risk-expectation-bindings/Cargo.toml
(cd research/work-items/RE-007-i3916-risk-expectation-bindings && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

The next questions are the remaining lower-half diagnostic formatter bindings
and the unrecovered risk decoder bodies. Risk identity remains open and
`total_function_windows` remains null.

Iteration 7 extends the original five-window packet by two existing comparisons
(50 bytes), based on reference revision `8aa8de52a6`. The new targets have
additional vtable aliases at `0x644be38` and `0x6467060`, respectively; this
packet checks the pinned descriptors above, not every alias. The decoder use
at `0x4094a1f` is outside the assigned half but is only a static caller witness;
no implementation or window outside the assigned half is changed.

Repository validation results are recorded in `offline.log`. No captured node
execution, full-component identity or closed denominator is claimed.
