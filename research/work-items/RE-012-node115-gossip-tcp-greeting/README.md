# RE-012 — What does an incoming gossip stream request before peer admission?

Components `node-runtime` and its `transport` dependency. Linux x86-64
node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local
reconstruction work. Addresses are linked hexadecimal VAs and ends are
exclusive. The captured program was read as ELF data. Rust tests used
rebuilt programs, synthetic data and local loopback.

## Evidence

Change types: non-ui

Proof of change: [TcpGreeting](../../../src/net-utils/src/gossip/greeting.rs)
reconstructs the initial bool, two-way group and singleton ID. The
[checked connection path](../../../src/node-runtime/src/connections.rs)
now consumes a framed greeting and applies the earlier
[admission decision](../RE-012-node115-connection-limits/) to the remote IPv4
address. The previous API only took a boolean indicating whether a
greeting had arrived. [Tests](../../../src/node-runtime/tests/tcp_greeting.rs)
use raw frame bytes, all four valid prefixes, truncations, both invalid
tags, invalid bool, the claim boundary, extended integer forms, a trailing
byte, exact and oversized frames, failed eligibility and verification,
duplicates, the state quota and the no-quorum branch.

Test results and runtime logs: [validation.txt](validation.txt) covers 46
runtime, 18 transport and 18 selected hl-node tests including all 10
end-to-end cases. The first transport run saw an unrelated rate-limiter
module in transition during rustdoc. The complete rerun passed. The full
repository run had an out-of-date dependency count. Two additional
dependency windows of 53 and 11 bytes were present in the registry.
The two census expectations were synchronized with the authenticated
totals. Both focused suites passed on rerun. No full-suite, hosted CI,
container or deployed-network claim.

[records.json](records.json) retains the 13 measured FDEs, offsets and
hashes, raw operands and instructions, vtable slots, literal records and
compiler comparisons. [rebuilt.hex](rebuilt.hex) is the concatenation of
the two field formatter FUNCs in record order. A second comparison using
the earlier bincode reader is in [reader-layout.json](reader-layout.json).

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.14.10 and GNU objdump 2.47.
Run from the repository root, using new directories for both release
builds. Cargo must retain bitcode for ThinLTO. The probe takes real
function pointers to keep the generic implementations reachable.

```bash
set -eu
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-tcp-greeting
make doctor
make verify
bash "$p/build.sh" "$d"
python3 -B "$p/verify.py" "$d"/thin{5,6}/greeting_thin.greeting_thin.*o
python3 -B "$p/reader_layout.py" "$d/reader-comparison"
objdump -d -Mintel --start-address=0x2ce1590 --stop-address=0x2ce172e artifacts/node/115/hl-node
export TMPDIR=/dev/shm CARGO_TARGET_DIR="$PWD/$d/target"
for crate in node-runtime net-utils; do
  cargo +1.95.0 test --offline --locked --manifest-path src/$crate/Cargo.toml
done
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
make reproduce
make catalogue-check
python3 -B -m unittest discover -s tests -p test_first_party_byte_census_115.py -v
python3 -B -m unittest discover -s tests -p test_node115_catalogue.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and interpretation

The stores at 2acd44e and 2ad14ac put 1,000 at +2248. The reader receives
the frame state at +2228, copies +20 to +28 and passes that budget at
2b79f4c. Both pollers call 2b79e30. The transfer at 2b79f70 reaches
2700010. Both decode calls there reach 2ce1590..2ce172e. The consumed
length need only be at most the slice length. The fields are independent
of the six-variant ABCI stream greeting.

| Wire field | Evidence | Result |
| --- | --- | --- |
| send_abci | 2ce15ae..2ce15e4 | One-byte claim, values 0 and 1. Invalid bool tag 8 |
| broadcast_group | 2ce15ef, 2ce1602..2ce160f, 451270 | u32 indices 0 Default, 1 SplitClientBlocks |
| id | 2ce1662, 2ce1675..2ce1696, 4553c0 | Only u32 index 0 Live |

The two u32 reads charge four bytes each at 2cd79d4 even for compact
encodings. Thus a three-byte greeting needs a decoder budget of nine.
The enum errors use tag 5 with the type names at 606dc4 and 60f742.
At 2ce171f only the bool and group are stored alongside success byte 12
(hex). The outer Debug implementation at 2b40880 passes offsets 0, 1
and 2 to the three field formatters. The last field is zero-sized.
Vtable slots 644a640 and 644a660 independently bind the group and ID
formatters to 2b415d0 and 2c7bc50. This resolves the earlier layout
probe's placeholder variant names.

Both callers mask the first two output bytes and put them at +2206 and
+2207. Only +2206 is passed in EDX to slot 64e7318. The second caller
checks this byte at 2ad1793 before consulting slot 64e7348. The callee
at 4fb98f0 references ClientBlock::hash_quorum. False reaches the
no-quorum message at 6055cf. The first caller lacks this additional
test. Both callers have a configuration-dependent shortcut when +90
is 4. The implemented method models the second caller with checks
enabled. It accepts the verification and role decisions as inputs.
The async poll state, complete role and configuration selection, remote
verification, cancellation, native timeouts and subsequent stream
ownership are open. The earlier boolean API remains available to
existing callers.

## Compiler comparison and limits

The two isolated transport builds agree. Of the 51 group bytes, 43
are raw equal. Of the 25 ID bytes, 21 are raw equal. The remaining
three four-byte fields are PC32 offsets with addend -4. Each source
relocation and native signed displacement resolves to the same literal
contents. All 64 unmasked mutations fail instruction comparison and
all 12 masked changes alter the binding. Only these two new ranges
are attributed to transport. The 253-byte outer formatter also
qualifies, with ten relocations, and was already registered. No second
credit is taken for it.

The ordinary non-LTO probe produced formatter sizes 47, 21 and 141
and a 389-byte decoder. The integrated ThinLTO decoder is 350 bytes
against 414. Its general runtime configuration adds a word before
the reader. The [layout experiment](reader_layout.py) uses the earlier
[RE-005 reader](../RE-005-node115-bincode-fork-cross-cgu-identity/),
leaving its source untouched. The temporary projection allows u8
inlining, retains out-of-line u32 and splits the two enum visitors.
The two rebuilt 414-byte bodies agree with each other and have 356
raw-equal bytes against the target. Six relocation fields leave 34
non-relocation differences, including register allocation and the order
of error stores. No decoder match is registered. Data, helper and
whole-ELF identity remain incomplete. No gate is requested.
The next question is which producer sets the configuration shortcut
and broadcast group before connection dispatch.
