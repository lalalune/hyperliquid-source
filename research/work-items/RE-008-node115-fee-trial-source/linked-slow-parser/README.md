# RE-004 #3913 · Linked slow decimal parser in trial admission

Fees on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 59200fd1bb5887f2c7f5633a4f897579e2596380. This compares the
existing MIT fee-trial contract test build and its licensed rust-core
dependency. No changes to the crate, Cargo.lock or release defaults.

## Evidence

Change types: non-ui

Proof of change: the ordinary release executable still reproduces
../fractional-fallback/core.txt with three different extents. Enabling
ThinLTO for this comparison gets all three full bodies into the same
linked trial executable as the four previous matches. Of seven bodies,
one is raw equal, six match outside 44 checked disp32 fields. 5235 of
5397 bytes agree raw. All 5221 bytes outside the fields agree.

Runtime logs: comparison.log gives ELF VAs, target FDEs, source nm
sizes, raw bytes, SHA-256, fields and destinations. The fallback at
4309a48 and the linked start call both reach the compared binary64
FromStr. See ../fallback-status for the outer converter chain.
16878c5 selects parse_decimal_seq at 1681ea0. The shift references
at 168797b and 16879b9 select 167e6e0 and 167e4a0. The latter's
two tables at 46f332 and 46f3b4 agree for all 130 and 1308 bytes.
The comparison checks nine panic references including eight distinct
24-byte locations and their pointed-to file names. It resolves
relative slots by addend, dynamic imports by versioned name, direct
calls by symbol and constants by the listed widths. Each displacement
is the last four bytes of a paired RIP-relative instruction or E8 call.
No other mask. One opcode change per function and each destination
XOR 1 failed the corresponding check.

Test results: offline.log contains both build hashes, versions and
18 passing tests per build. This supports a build configuration for
the parser. It does not establish original flags or full trial identity.
The seven dependency functions already have separate comparisons.
No registry or gate change. Panic callee bodies, dynamic library
implementations and exceptional behavior remain outside this result.
Next trace the two panic callees from this same linked parser.

## Reproduce

At repository root, offline. Only the independently built tests run.
Use the pinned rustc in offline.log and Capstone 5.0.7.

~~~sh
set -eo pipefail
p=research/work-items/RE-008-node115-fee-trial-source
d=$p/linked-slow-parser
r=src/node115-fee-trial
(cd "$r" && cargo test --locked --offline --release --test contract)
python3 "$p/fallback-status/replay.py" "$r"/target/release/deps/contract-???????????????? | diff - "$p/fractional-fallback/core.txt"
for out in 3913thin 3913thin2; do
  (cd "$r" && CARGO_PROFILE_RELEASE_LTO=thin cargo test --offline --locked --release --test contract --target-dir "../../work/$out")
  sha256sum work/$out/release/deps/contract-????????????????
  python3 "$d/replay.py" work/$out/release/deps/contract-???????????????? | diff - "$d/comparison.log"
done
sha256sum -c "$d/MANIFEST.sha256"
~~~
