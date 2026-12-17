# RE-009 #3923 · Heights supplied to the daily EVM prune filter

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [parent](../README.md) traced the failed prune. [RE-015](../../RE-015-evm-prune-policy-115/README.md)
left the three input heights open. This packet joins their producers in
`0x38c56f0..0x38c6589` to the comparisons in `0x3d5dca0..0x3d5dfb0`.
All addresses are linked ELF VAs. The FDE extents come from
`work/index/node-115-fde.tsv`. Text offsets subtract 0x1000, read-only
strings use VA directly and the marker descriptor subtracts 0x2000.

## Evidence

[Raw windows](offline.log) and [probe](probe.py) show the following
mapping. At 0x38c615e RDI is the output, RSI points to caller RSP+0x150.
The three fields are pointers. Each scan starts independently over the
same 32-byte rows, with height at +24.

| First successful test in scan order | Caller spill | RSI field | Filter condition for unmarked height h |
| --- | --- | --- | --- |
| Forward TAR_COMPLETE | +0x140 | +0x20 | h >= lower |
| Forward decimal key lookup | +0x138 | +0x28 | h < upper |
| Reverse TAR_COMPLETE | +0x148 | +0x30 | h <= cap |

1. The key search runs first. At 0x38c59b8 R10 loads the height,
   saved at +0x120. The digit pair table at 0x46ea12 runs from 00
   through 99. The loop splits off groups of 10,000. At 0x38c5b44
   the length difference is retained while memcmp compares the shorter
   length. A nonzero comparison replaces that difference. Equality goes
   via 0x38c5b7d to 0x38c5bfd and copies the saved height to +0x138.
   A miss can descend via +0x118 or advance to the next row. Exhaustion
   reaches the yesterday diagnostic at 0x4470e2. This supports exact
   decimal string membership. The key collection is supplied externally
   in Rust. Its construction at 0x15b54d0 remains unresolved.
2. Both scans format the row directory and the 12-byte TAR_COMPLETE
   descriptor at 0x648b938 with the slash template at 0x43aa84.
   Calls at 0x38c5cc0 and 0x38c6036 use the same slot, 0x64e0950.
   The forward cursor advances by 32 before the hit load at 0x38c5f98
   reads cursor minus 8. The reverse cursor starts at end minus 32 and
   retreats by 32 before 0x38c60ed reads cursor plus 56. Both therefore
   read the tested row's height. Either exhausted scan reaches the
   no-tarred-checkpoints diagnostic at 0x445f13 via 0x38c641e or
   0x38c6059. A lone hit is tested again.
3. At 0x3d5dcd6 the collector saves the pointers at its own offsets
   0, 0x50 and 0x48. The unsigned branches at 0x3d5de88, 0x3d5de91
   and 0x3d5de9b reject at/above upper, reject below lower, then select
   through cap. The [existing collector](../../RE-009-node115-abci-maintenance-identity/README.md)
   handles straggler warnings and MARKED_FOR_DELETION. That marker can
   bypass an empty interval only once the caller's three searches succeed.

The independent `select_tarred_evm_checkpoints` helper in
`src/node115-abci/src/engine.rs` accepts post-sort entries and passes
the bounds to the existing candidate iterator. The small sort at
0x4373cf0 compares unsigned heights in ascending order. No global order
or tie behavior is assumed for the large path through 0x64e9410.
The two error variants model diagnostic classes. No dispatcher hook,
filesystem effects, native error layout, calendar reconstruction, removal
or whole-body match is claimed. Next trace the key construction before
assigning filenames or parsing rules to the lookup.

## Offline reproduction

Run at repository root after `make index fde-index`. Python 3.12.3,
GNU binutils 2.42, Rust 1.95.0. Only the independent test executable runs.

```sh
p=research/work-items/RE-009-node115-maintenance-prune-error/height-filter
s=src/node115-abci
python3 "$p/probe.py" > work/height-static.log && diff "$p/offline.log" work/height-static.log
! python3 -O "$p/probe.py"
cargo +1.95.0 build --locked --offline --manifest-path "$s/Cargo.toml"
rustc +1.95.0 --edition=2024 --test "$p/check.rs" -L dependency="$s/target/debug/deps" --extern node115_abci="$s/target/debug/libnode115_abci.rlib" -o work/height-check
work/height-check --test-threads=1
(cd "$s" && cargo +1.95.0 test --locked --offline -- --test-threads=1)
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline test excerpts](tests.log) include the source hashes. On published
base 9266b6f065877d4ac5368669debfdf706dac3b62 the existing
`cargo +1.95.0 test --locked --offline --test evm_maintenance` passed
six tests but the same check.rs imports failed. After the helper and
fast-forward to 9a8994969ee4a4c2fb351a51d165b34b13b28942, four new
tests passed and ABCI passed 123 with one host LZ4 test ignored.
On 3ce8a8345f19c7d0b7e692890d4bf829b923c300 the same four passed again
and the expanded suite passed 126 with one ignored.
The probe rejects six in-memory bit flips after authentication.
Strict `cargo +1.95.0 clippy --offline --locked --lib --no-deps -- -D warnings`
in the component failed on seven existing state diagnostics. Appending
`-A clippy::ptr_arg -A clippy::collapsible_if` passed.

The following optional identity rebuild checks were blocked by missing
Capstone and uncached chrono respectively.

```sh
d=research/work-items/RE-009-node115-abci-maintenance-identity
python3 -B "$d/dispatch.py" --out work/height-dispatch
cargo +1.95.0 build --lib --locked --release --offline --manifest-path "$d/probe/Cargo.toml" --target-dir work/height-dispatch -j4
```

Neither probe imports engine.rs. Their maintenance.rs and evm_checkpoint.rs
inputs are unchanged. Recounting the saved bodies against #115 gives
683/832 dispatcher and 712/784 collector raw, all 680 and 708 remaining
bytes equal after excluding only the existing 38 and 19 four-byte RELA
fields respectively. This does not rebind destinations or rebuild objects.
The new caller checks use no masks. No progress gate changes.
