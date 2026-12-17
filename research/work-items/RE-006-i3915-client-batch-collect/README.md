# RE-006 #3915 client-ID cancellation collection helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8dd69319b46d5774b6be536a63fc38af3d736f2b`. Orderbook allocation,
**rust-alloc dependency credit only**. All addresses are ELF virtual addresses.

## Question and evidence

Can both cancel batches select the same conversion specialization but
different result collectors? The [earlier route evidence](../RE-006-node115-whole-orderbook-proof/README.md)
established both paths and rebuilt the converter separately. None of the
five helpers had a registered comparison on the base. This packet
reproduces the converter from its two batch callers and adds both result
collector comparisons. The extension from commit `08232bd52f` also compares both folds.

| Dispatcher | Batch | Conversion | Result collector | Fold | Single cancellation |
|---|---|---|---|---|---|
| 0x5133120 | 0x556f2c0 | 0x5b31050 | 0x5b31ea0 | 0x5864a40 | 0x55f77c0 |
| 0x5132f80 | 0x556f420 | 0x5b31050 | 0x5b320d0 | 0x5866670 | 0x55f8530 |

The verifier decodes calls from FDE starts at dispatcher +0xba, batch
+0x7f and +0x137, collector +0xb6 and +0xe1, and fold +0x137. Each compiled
batch has two calls to Vec SpecFromIterNested. Following their object
symbols in order selects one shared converter and two distinct collectors.
The latter have identical unlinked bytes. Swapping the two fold destinations
fails verification. Both unwind through the same Vec cleanup at 0x5b0c670. Following
the collectors' two fold symbols in turn selects different per-item calls
at +0x137. Each loop releases 32 times the input capacity on normal and
unwinding exits.

The earlier Result-to-Result projection produced a 397-byte fold. Separating
the asset and ID locals and binding the cancellation result before matching
it as an optional error yields the observed 531 bytes. Both copies compare
the returned word with 0x1a2. On equality they skip the 110-byte error
payload copy and retain that tag. On error they copy the payload and tag.
Option is a compatible representation inferred from this behavior. The
exact source type remains unknown.

## Implementation and comparison

`batch.rs` reuses the repository's MIT conversion layout and mapping from
`RE-006-node115-whole-orderbook-proof/convert.rs`. Its two batch projections
consume 20-byte requests, move the asset and tagged client ID to 32-byte
records and collect 112-byte, 16-aligned outcomes. The field names, Rust
error types and allocation shim are projections. The tests inject predicate
and cancellation results to check the length guard, saturation, result
order and layouts. They do not execute the node.

| Complete .text FDE | Raw equal | Equal outside RELA | Verified operands |
|---|---:|---:|---:|
| 0x5864a40..0x5864c53 | 518/531 | 515/515 | 4/4 |
| 0x5866670..0x5866883 | 518/531 | 515/515 | 4/4 |
| 0x5b31050..0x5b311a4 | 325/340 | 320/320 | 5/5 |
| 0x5b31ea0..0x5b31fb9 | 255/281 | 249/249 | 8/8 |
| 0x5b320d0..0x5b321e9 | 255/281 | 249/249 | 8/8 |

`bodies.bin` contains the unmodified compiler sections. `records.json`
retains the raw differences, symbols, ordered destinations and actual
relocations. Only the four-byte PLT32 and GOTPCREL fields are excluded
from non-relocation comparison. Each displacement is checked separately
against a pinned FDE, RELATIVE GOT slot or the _Unwind_Resume PLT and
JUMP_SLOT. No placed bytes. All five are relocation-qualified only.
Controls flip an opcode and every operand, omit one relocation per body
and swap the fold and per-item targets (43 rejections).

## Reproduce

From the repository root with Rust 1.95.0 and the Python, Capstone and
pyelftools versions in [offline.log](offline.log), run

```sh
d=research/work-items/RE-006-i3915-client-batch-collect
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier runs two clean `cargo +1.95.0 rustc --offline --locked
--release --lib -- -Csave-temps -Crelocation-model=pie` builds with ThinLTO,
256 CGUs, opt-level 3 and overflow checks on. Registration checked all
registry intervals before and after the additions. Replay checks for drift
and overlaps.

Both first-party batch candidates are 332 bytes versus 343 on #115.
The exact error variants, user predicates and per-item
behavior remain outside this comparison. No first-party bytes or gate
changes. Next, resolve the batch guard and counter code generation.
