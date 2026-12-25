# RE-010 #3920 HIP-3 disabled-state binary identifier diagnostics

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
This extends the parent RE-007 visitor evidence into the error formatter and
tests the independently authored codec. The integrated metadata reader already
has generic variant handling. This change fills the standalone codec gap.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Rust/Cargo
1.95.0 and the existing lockfile, run the following offline commands.

```sh
c=src/node115-hip3-disabled-state-codec
d=research/work-items/RE-007-hip3-disabled-state-codec-115/byte-visitor-diagnostics
cargo test --offline --locked --manifest-path "$c/Cargo.toml"
cargo clippy --offline --locked --manifest-path "$c/Cargo.toml" -- -D warnings
rustfmt --edition 2021 --check "$c/src/lib.rs" "$c/tests/byte_visitor.rs" "$d/probe.rs"
python3 "$d/replay.py"
```

## Evidence

Change types: non-ui

Test results: six codec tests, Clippy and changed-file rustfmt pass.
`cargo fmt --manifest-path "$c/Cargo.toml" -- --check` reports existing
differences only in untouched tests/adversarial.rs. Base make verify passed.
Base make catalogue-check failed in tools/byte_progress.py:498 on overlapping
windows including sysroot-data and vaults-relro at 0x63f3c50. No registry edits.

Proof of change: running the same Cargo test command with `--test byte_visitor`
and the new test on the base library produced E0599. It passes after adding
DisabledState::visit_bytes in src/lib.rs. See offline.txt for versions,
input hashes, raw FDE bytes, relocation rows and both comparison results.

Runtime logs: offline.txt. Only the Rust reconstruction runs natively.
The parent tool decodes .eh_frame and interprets selected visitor instructions
with stubbed calls. The parent instructions.tsv supplies the disassembly.
To inspect both formatter bodies use GNU objdump -d -Mintel with
--start-address and --stop-address set to the bounds below on
artifacts/node/115/hl-node.

## Implementation and comparison

Observed ELF VAs are half-open. Visitor [0x2b95310,0x2b954e8) returns the
success word or calls via 0x64df640 at 0x2b95466. RELATIVE resolves the
slot to 0x141ca00 (catalogued alloc String::from_utf8_lossy). The converted
pointer and length go to 0x17fbba0 at 0x2b9548b alongside 0x644cbe8 and
count four. Both cleanup edges use 0x64df4a0 (0x635de30) for positive
capacity. The visitor copies a 32-byte error. The Rust API exposes its
message and leaves allocation cleanup to Rust.

The nonempty branch of [0x17fbba0,0x17fbc24) selects format data at
0x4365be and the list formatter via 0x64dfee0, then calls 0x18be120.
For count four [0x5c4f1a0,0x5c4f329) bypasses the one/two/empty cases,
writes seven bytes at 0x9451d5, formats each name through 0x44617d,
and separates subsequent names with two bytes at 0x9451dc. The loop
advances by 16 bytes per string. Replay resolves these references and
the four relocated names directly. Formatting is inferred from these
paths and Rust format descriptors. Python UTF-8 replacement models
the lossy helper. Neither helper nor allocation behavior runs natively.

## Results and limitations

Each rustc build (opt-level 0 and 3) agrees on 1906/1906 inputs,
including four tagged successes, 1754 borrowed errors and 148 errors
with owned conversion in the visitor model. Mutating the expected
validator spelling breaks 1902 comparisons and replacing the UTF-8
replacement character with a question mark breaks 148. No masks,
new byte-window registration or gate requested. Diagnostic agreement
does not establish native layout, allocator, unwind, whole-ELF identity
or all malformed inputs. Next compare the distinct JSON Result error
path at 0x2b954f0 and its helper 0x2cf1360.
