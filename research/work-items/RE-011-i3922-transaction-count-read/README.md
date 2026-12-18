# RE-011 · #3922 · Transaction count under the shared read lock

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1; base 9b586d10f9. Partial identity evidence.
Intended files: this packet, fp-evm-rpc shard, evidence pins and generated catalogue.

## Evidence and bounded result

The complete .eh_frame range at ELF VA `0x2a47710..0x2a47da3` contains
1,683 bytes. The unmodified Rust compiler section has 1,500 raw-equal bytes,
46 four-byte relocations, 22 symbol/destination bindings, and zero
non-relocation differences. No byte window previously covered this range.
The two calls at `0x2a255e0` and `0x2a25cf6` connect it to the transaction-count
handler at `0x2a25500`. This packet adds one FDE, not its out-of-line helpers.

The capture contains lock, address and site references in that order. The
callback copies the site, acquires the shared lock at +0x6a8, and calls
`0x3d48970` with the table at chain+0x1c98 and a copied 20-byte address.
The chain pointer is at lock+0xb00. The lookup result tag 2 selects the error
path; other tags distinguish absent and present accounts. The present value
projects its word at account+0x40. Absence and errors return zero. String-like
error payloads are freed, including the zero-capacity and opaque-error cases.
The existing timing path samples writer overlap before releasing the guard.
The complete 60-byte LSDA is checked, including the cleanup paths.

The account name, nonce interpretation, error variant names and opaque spans
are inferred Rust types. The observed branching, offsets, call destinations
and byte comparisons are separate binary observations. The database helper,
sampling/reporting and lazy initializers remain models. No equivalence for
their bodies, original type definitions or full API behavior is claimed.

## Source and controls

MIT independently authored probe, adapted from the committed
[read callbacks](../RE-011-i3922-read-callbacks/README.md) and an unfinished
local transaction-count probe. The lookup remains an explicit non-inlined
model. Result projection first discards the error, then maps the optional
account. The address is copied before lookup, as observed in the target.
No target bytes or destination operands are supplied to compilation.

The comparator authenticates the full target digest, FDE extent, direct
callers, GOT resolutions and a bijective symbol/destination map. Only actual
object PC32, PLT32 and GOTPCREL fields are excluded; their source operands
must be zero. All five constant-pool values and both once.rs Locations match.
Lazy static and vtable layouts are checked with their pointer slots separate.
There are no jump tables. Linked placement and vtable helper bodies remain open.

The negative source variant changes the absent-account default from zero to
one. Corruption controls change an opcode, remove a relocation, split a
binding, and alter constant bytes, a panic path and the LSDA. Rust tests cover
nonce boundaries, absence, all modeled error variants, tracked/untracked
reads and guard release when lookup panics. These execute only the probe;
the captured node is never executed.

## Reproduce

Python 3 with pyelftools 0.33, rustc 1.95.0 (59807616e), locked offline Cargo
cache. Release: opt-level 3, ThinLTO, 16 codegen units, overflow checks.
From the repository root:

```sh
p=research/work-items/RE-011-i3922-transaction-count-read
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[records.json](records.json) preserves compiler fields, raw difference offsets,
referenced data and bindings. [offline.log](offline.log) preserves results.
Identity remains false. Remaining Slice B work includes the other lock
callbacks and receipt/store polls; this is not a closed component denominator.
