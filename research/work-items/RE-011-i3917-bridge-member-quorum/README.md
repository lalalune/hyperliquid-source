# RE-011 · #3917 · Member quorum in the deposit vote path

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One previously uncompared bridge FDE at ELF VA `0x41f7c40..0x41f8034`.
The starting point is the [logical model](../../../src/bridge/src/deposit_votes.rs)
at `5138039666` and the [deposit vote evidence](../RE-011-node115-bridge-deposit-votes/).

## Observations

The vote insert at `0x368d380` calls `0x3687710` at `0x368dd41` and
`0x368dde0`. That function builds an address set at `0x36878e0` via
`0x451f3b0` and passes it in RDX at `0x36878ee`. The second caller
`0x3686fc0` has the same pair at `0x36871fa` and `0x3687208`. Both
callers retain their existing l1-shared allocations. No caller or
standard library window is added here.

At `0x41f7c4e` the first argument supplies a double. UCOMISD followed
by JNE and JNP returns true for either signed zero, while an unordered
comparison continues into the loop. The set in RDX supplies the loop
length. The pointer loaded through RSI at `0x41f7c7e` supplies both
the search tree and the final length at `0x41f7fd5`. Each key comparison
uses 20 bytes. A hit contributes one to a checked sum. MULSD and
UCOMISD/SETA at `0x41f7fef..0x41f7ffa` implement a strict threshold.

## Interpretation and build

[quorum.rs](quorum.rs) counts distinct voting members and compares that
count with the fraction times the entire electorate size. It uses the
observed traversal direction, with copied keys. The exact larger
structures containing the fraction and electorate reference remain
unknown. Changing the release codegen unit count from three to sixteen
in a local rustc experiment gave 994 bytes instead of 1,012. The chosen
partition reproduces this body without establishing the original build.

[records.json](records.json) gives all field offsets and raw differences.
One relocation-qualified window, 976/1,012 raw and 976/976 outside nine
four-byte RELA fields. No raw-equal or unmatched windows in this packet.
[body.bin](body.bin) contains the original unlinked Rust object section.
The verifier checks each observed destination independently of the mask.

* GOT references resolve to the memcmp import at `0x64dfb50`, two
  unwrap calls via `0x64df830` to `0x1680c10`, and the overflow call via
  `0x64df520` to `0x1681da0`. Both panic targets have the expected messages.
* Both 16-byte conversion constants agree with the object at `0x451210`
  and `0x450170`.
* The three Locations at `0x646ebd8`, `0x646aa60` and `0x64841f0` agree
  in file bytes, length, line and column with the compiled B-tree navigation
  and iterator sum locations. The two navigation references cross object files.

## Evidence

Run on Linux x86-64 with Python 3.12 and Rust 1.95.0.

```sh
p=research/work-items/RE-011-i3917-bridge-member-quorum
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/member-test
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes the pre-registration check, two fresh
builds in separate empty Cargo homes, exact call sites and overlap checks,
1,012 single-byte flips, nine field omissions and nine redirected fields.
Rust tests exercise signed zero, NaN, equality, the adjacent lower threshold,
nonmembers and a multi-level tree. Static comparison only. The original
node was never run. No acceptance gate changes. The next open question
is the state change between the two decisions in the deposit insert.
