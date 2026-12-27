# RE-001 · #3906 · Variable-period rate vote split

**Foundation, Linux x86-64 node #115**

SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`

The Rust classifier at [split.rs](split.rs) reproduces the complete
`0x36740c0..0x367466d` FDE. This resolves the variable-window near miss in
[the earlier vote split](../RE-001-node115-p06-vote-split/README.md). The
fixed-window sibling at `0x3673b80` and the caller at `0x422c960` are excluded
from the registration.

## Observed calls and layout

All addresses are original virtual addresses. The only direct call found in
the pinned executable to `0x36740c0` is at `0x422c9bd`, inside the timed
`median_risk_free_rate` dispatch. No relative data relocation points to this
entry. The preceding bucket check at `0x3673a10` divides nonnegative Unix
milliseconds by the word at state offset 48, compares the last bucket at
offset 56 and calls the dispatch at `0x3673b63`. The name at `0x7bb4e3` and
the dispatch are described in [the rate caller](../RE-001-node115-median-rate-bucket-run/README.md).
This call chain supports Foundation ownership.

* The split receives output storage, a state pointer and a copied time.
  It walks the map at offset 16. Two ring slices implement the small case.
  The tree case calls `0x37c3960` at `0x36742cc`. Each step copies a 20-byte
  key and a 24-byte value, with a 48-byte stride in the result vectors.
* At `+0x45` the split takes the unsigned period from offset 48. It divides
  by 1000, selects a finite value or zero, multiplies by 1.1, then applies a
  second finite guard. For the modeled positive integer period both
  conversions are finite. The unchecked divisor in the upstream check
  motivates `NonZeroU64`. This split alone cannot establish its Rust type.
* A row stays current exactly when its time plus the window is later than
  the supplied time. Equality expires. The split preserves order within
  each vector and returns current before expired. Mutation and aggregation
  happen in the caller. [votes.rs](votes.rs) gives the value the inferred
  rate and time types. The vote payload is copied unchanged.

## Complete comparison

[records.json](records.json) contains raw compiler bodies, FDEs, CIEs,
LSDAs, compiler symbols, addends, data bytes, target bindings, byte offsets
and both failed controls. [body.bin](body.bin) is the placed Rust export.
Only the 18 four-byte words in the object's own relocation table are
resolved. For each such word the verifier writes the symbol address plus
the signed addend minus the address of the field. Source generation and
placement read no native instructions.

| Comparison | Equal bytes | Treatment |
| --- | ---: | --- |
| Unplaced object | 1,382 / 1,453 | Raw |
| Outside 18 compiler fields | 1,381 / 1,381 | 72 bytes excluded for this diagnostic |
| Placed function | 1,453 / 1,453 | No masks |
| CIE at `0x103d604` | 32 / 32 | Personality reference |
| FDE at `0x11ee530` | 84 / 84 | CIE, entry and LSDA links, including all CFI and padding |
| LSDA at `0x2b9d18` | 20 / 20 | Raw |

The eight PC32 references select two unsigned conversion constants,
1000.0, infinity, 1.1 and three loads from the 12-byte maximum date at
`0x4679d0`. Its addends are 0, 4 and -4. The seven GOTPCREL words resolve
through dynamic relative relocations to the seconds conversion at
`0x15ed960`, Chrono time and date addition at `0x162a9a0` and `0x16290d0`,
two growth calls to `0x43bc3d0` and two deallocations at `0x635de30`.
The three PLT32 words bind the iterator and two jumps through the
`_Unwind_Resume` PLT at `0x63f0a50`. The verifier checks the PLT import,
GOT contents, target literals and the complete unique overlapping FDE.

The controls change one source choice each. Ordinary branches for both
finite guards yield 1,469 bytes, with the first difference at `+0x45`.
Calling the function directly in the driver preserves length but swaps
RAX and RCX during the two-vector return. That build gives 1,446 / 1,453
after placement. The chosen driver exercises the Rust function-pointer
ABI. It does not imply the native call is indirect. The first guard uses
`select_unpredictable` to recover the observed placement of the multiply
and separate zero paths. Neither the source spelling nor the original
compiler's rationale is established.

As in the fixed case, a push in a separate crate keeps the grow instance
external. The local tree wrapper must compile to a single tail jump to
the standard B-tree iterator. Its role is bound to the native iterator
entry. The local iterator itself measures 506 bytes versus 538 at the
native entry. This packet claims no independent callee, data, caller,
runtime, component-gate or whole-ELF equivalence.

## Reproduce

Run in Bash at repository root with Rust 1.95.0 for Linux x86-64,
cached dependencies, pyelftools and Capstone. [offline.log](offline.log)
records versions, hashes, build results and tests. The two Cargo projects
provide their own locked dependency graphs. The probe links Chrono 0.4.38
through the Foundation crate and uses tikv-jemallocator 0.6.0. The build
runs the newly compiled fixtures only. The captured executable is read as
data.

```sh
p=research/work-items/RE-001-foundation-rate-vote-split
d=research/work-items/RE-001-node115-foundation-occurrences
out="$PWD/work/rate-vote-split"
mkdir -p "$out"
export RAYON_NUM_THREADS=1
CARGO_TARGET_DIR="$out/occurrences" cargo +1.95.0 build --release --locked --offline -j1 --manifest-path "$d/Cargo.toml"
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_TARGET_DIR="$out/base" cargo +1.95.0 build --release --locked --offline -j1 --manifest-path src/node115-base/Cargo.toml --lib
for n in splitA splitB; do bash "$p/build.sh" "$out" "$out/$n"; done
bash "$p/build.sh" "$out" "$out/splitCtrl" control
bash "$p/build.sh" "$out" "$out/splitDirect" direct
bash "$p/build.sh" "$out" "$out/splitTests" tests
python3 -B "$p/verify.py" --builds "$out"/{splitA,splitB,splitCtrl,splitDirect}
python3 -B "$p/verify.py" --rows "$out/rows.json"
python3 -B tests/test_foundation_rate_vote_split_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only a fresh four-build comparison accepts `--write` to regenerate the
exports. The two selected builds must agree exactly, including raw
symbols. Moving the workspace changes Cargo path fingerprints. Only
for comparison of fresh exports to the archive, the verifier permits
Rust hash suffix changes and different anonymous labels for the checked
maximum-date literal. All instructions, constant bytes, field positions,
roles, addends and unwind bytes must still agree.

[tests.rs](tests.rs) checks wrapped small storage, tree promotion,
strict fractional boundaries, extreme positive periods, saturation and
payload bits. The Python replay rejects edited code, extents, relocation
sites, kinds, widths, names, values, addends, unwind records and both
failed alternatives.

The next question is which inlining context yields the native 538-byte
tree step with these concrete key and vote types.
