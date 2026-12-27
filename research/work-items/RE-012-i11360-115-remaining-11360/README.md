# RE-012 #11360 · GossipStatus integer failures across two response decoders

Node-runtime / serialization, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3a2ab957b183a2955a8848616ff36a956d078d9c. MIT offline test.

The nine status rows in RE-012-i11360-rpc-peers-status-long-certs-w1
cover invalid options but no invalid integer marker in a status field.
Their original results open static.log (hash checked, no rerun).
RE-005-node115-field1-5-varint-reader already distinguishes scalar routes.
The new check follows both response copies through all five status call
sites, including the optional round, to the final three error bytes,
budget and unread count. It resolves two distinct fast error slots.

## Observations

ELF VAs. static.log records the eight FDEs, complete body hashes and
selected instructions. Header at 0xb9ea40, zR CIE at 0xca6ed8, .text
file offset VA minus 4096, .rela.dyn at file offset 0x6be8.
Selector 2 and marker 1 reach calls 0x2e46771 and 0x5aac886.
Status starts 0x2ce1730 and 0x5aabd20 each call their own u64 reader
(0x2cd7ac0 and 0x5821250) at offsets 25,56,88,120,275 decimal.
The last requires another marker 1. With limits enabled each reader adds
8 before comparing and retains the new count on ordinary excess.

* At remaining 8 the shared 0x58225c0 advances the slice before
  classification. At 9 the inline paths leave it unchanged on FE and FF.
  FE uses table entry 3, FF the above-range edge. Fast slots 0x64e6c40
  and 0x64e7f78 both have RELATIVE addend 0x5822700. Slow errors use
  the latter. The constructor writes 3, SIL, DL.
* Status error branches go to offsets 0x13e, 0x166, 0x18f, 0x18f,
  0x202. The first two copy stack +9 directly via dword loads, the
  middle pair stage it at +0x28, the last uses R9B and R8W. All preserve
  scalar bytes 0..2 at result +8..10 and set the leading qword to 2.
  The callers test that qword and forward SIL/R9B/R8W to +8/+9/+10
  at 0x2e4697b and 0x5aaca8c, writing qword 5 at +0. Padding excluded.

## Inference and comparison

Using the prior tag/option charge 5, inline prefix values 7,8,9,10
and one extra optional-round marker, charges are 13,21,29,37,46.
For FE/FF at remaining 8 expect [3,3,4/12] with 7 left, at 9
[3,2,4/12] with 9 left. One unit short gives tag 2 at +8 and leaves
the entire failing field unread. Only the tag is meaningful for that error.
Field names follow src/net-utils/src/gossip.rs and the separate charges
agree with src/bincode-fork/src/de.rs GossipStatusWire.

replay.py combines manually traced transfers with decoded immediates,
tables and relocations, checking rust.log for each copy. It corrupts each
fast slot in memory as a negative control. status.rs is a partial independent
model for these prefixes. None denotes outside scope. No captured code
execution, general decoder, source byte match, normalization, full helper
closure or gate credit. Next check truncated multi-byte fields through
the same five returns.

## Reproduce

From repository root, Python 3.12.14 with Capstone 5.0.7, rustc 1.95.0
59807616e, Darwin arm64 host. No Cargo dependencies. Use a fresh scratch
directory. The Linux object is compile-only. Default cc failed during
SDK discovery and the first comparison lacked rust.log. Both host
runs passed with SDKROOT set to the installed macOS SDK and CLANG
set to its Command Line Tools clang executable. Export those variables
before replay on Darwin. On Linux use the default host linker.

```sh
d=research/work-items/RE-012-i11360-115-remaining-11360
t=$(mktemp -d)
rustup run 1.95.0 rustc --edition 2021 -O --target x86_64-unknown-linux-gnu --emit=obj "$d/status.rs" -o "$t/status.o"
rustup run 1.95.0 rustc --edition 2021 -O -C linker="${CLANG:-cc}" "$d/status.rs" -o "$t/status"
"$t/status" > "$t/rust.log"
cmp "$t/rust.log" "$d/rust.log"
python3 -I -B "$d/replay.py" > "$t/static.log"
cmp "$t/static.log" "$d/static.log"
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
```
