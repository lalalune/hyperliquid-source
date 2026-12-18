# RE-001 #3906 · Critical-message initial state

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## What distinguishes the two cleanup paths?

The initializer stored at `0x64efeb8` covers the full FDE
`0x150c020..0x150c1de`. The [earlier probe](../driver.rs) has a 432-byte
body and a shared first-tracker cleanup. Its [negative result](../records.json)
is retained. Passing the two tracker results directly into an inlined Rust
builder gives the first tracker two separate drop sites. The compiler emits
446 bytes, of which 396 match directly. All 386 bytes outside the 15
four-byte compiler relocations agree. The [raw record](records.json) contains
both the raw difference offsets and each destination. The only credit is the
owner body. The two cleanup bodies were already registered.

| Failure while executing | Landing address | Observed action |
| --- | --- | --- |
| First tracker load | None | No completed tracker to destroy |
| Second tracker load | `0x150c1c5` | Destroy the first tracker and resume |
| Allocation failure handler | `0x150c1a8` | Destroy second then first and resume |
| Cleanup from the allocation error | `0x150c1bf` | Call panic-in-cleanup |
| Cleanup from the second load | `0x150c1d8` | Call panic-in-cleanup |

The compiler emits the same 44 LSDA bytes as at `0x17623c`, including
all six regions. The sixth region covers the common resume tail. This
comparison does not include the complete CIE, personality or frame encoding.
The successful build also reproduces the previously checked 155-byte
`0x150c320` and 267-byte `0x150c3c0` drops, including all six deallocation
operands through `0x64df4a0`. A separate static library build with exported
roots gets the owner extent right but produces 161 and 273 bytes for those
children. [The unsuccessful comparison](negative.log) includes the source
bytes and relocation fields. No child bytes were trimmed.

## Target and inference

The first caller location in `base/src/crit_msg.rs` is line 766, column 13.
It calls `0x154a360` for `crit_msg_ignore`. Line 767, column 13 calls
`0x1549e20` for `bug_alert_ack`. The prior verifier checks those names,
the tracker fields and the two 1,341-byte FDEs. The new probe checks the
source type at each call independently. File loading remains a compile-only
boundary. Neither load implementation is matched here. The probe's own
location records name `driver.rs` at lines 86 and 87. Only their order and
column agree with the target.

The calls return 96-byte objects at stack offsets 0 and 96. The success
path moves them into output offsets 48 and 144. It allocates 20 bytes
through `0x64df480`, writes `N/A (non-production)`, and initializes the
empty string, two absent values, three empty tables and the zero tail.
The literal at `0x465b7c` matches in full. The two references to
`0x63fc200` and `0x63fc210` are the halves of one descriptor. The former
has a relative pointer to the all-ones group at `0x450150`. The latter
uses ELF addend +12. The output layout is checked at compile time.

The field names, option wrappers, empty table key types and builder
boundary are Rust representations consistent with these instructions.
They are not recovered declarations. Allocation, panic helpers and
`_Unwind_Resume` are checked at the call boundaries. We make no equivalence
claim for their implementations, the entire lazy initializer, races, or the
component. No captured binary was executed.

## Offline replay

Use the repository root and the dependency inputs from commit
`e95072f36e0ee090711d6a2d15000718c7c9b92b`. The earlier map-helpers
manifest required a lock update locally. This replay uses the existing
locked base and occurrences crates. It leaves both lockfiles unchanged.
Use a fresh output directory. The object probe is compiled only.
The executable tests use in-memory loaders and drop markers.

```bash
set -eu
p=research/work-items/RE-001-node115-foundation-message-init/critical
deps=research/work-items/RE-001-node115-foundation-occurrences
w=$(mktemp -d "$PWD/work/critical-115-XXXXXX")
export CARGO_BUILD_JOBS=4
CARGO_TARGET_DIR="$w/occurrences" cargo +1.95.0 build --offline --locked \
  --manifest-path "$deps/Cargo.toml" --lib --release
CARGO_TARGET_DIR="$w/base" CARGO_PROFILE_RELEASE_LTO=thin \
  CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build --offline \
  --locked --manifest-path src/node115-base/Cargo.toml --lib --release
for run in a b; do
  bash "$p/build.sh" "$w/$run" "$w/occurrences/release/deps" "$w/base/release/deps"
  python3 -B "$p/verify.py" "$w/$run"
done
python3 tests/test_foundation_critical_builder_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) records both builds and the compiler and input
hashes. The regression cases flip each code and relocation byte separately,
swap the two different cleanup targets, change the descriptor addend and
alter every byte of the label, descriptor, control group and LSDA.
The target body hash is independently recomputed by the byte catalogue.
