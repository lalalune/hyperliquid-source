# RE-012 #11360 | B2 integer errors missing from the TCP formatter

Transport and serialization, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c862dc5d8bcc049d0134e872bb4b8bdac45cc12b.

## Evidence

Change types: non-ui

Proof of change: rpc-error-release stopped at a modeled format call.
RE-001-node115-tcp-bincode-error-format covered 12 names. The fork
already knows the thirteenth. This replay checks the connection to
actual B2 failures and compares both Rust paths to interpreted output.

[Native trace](native.txt) lists pointer slots, targets and lengths,
half-open ELF VA FDE hashes and visited bytes. The 0x64e1940 formatter
0x1609a70 supplies a reference and 0x16087a0 to 0x1680500. We check
the default argument there and separately invoke that Debug function
with a rebased reference. Tag 3 jumps to 0x1608aba. The field helper
0x167d950 dispatches expected through 0x6403200 to 0x1609a40 and
found through 0x6403220 to 0x1609930. Both fetch length 8 at 0x46aa90
and pointer 0x459bc8 via 0x6403368 for index 12. The indirect arm first
dereferences its input. Shifting just that modeled relocation by one
changes Reserved to eserved@.

Test results: [vectors.tsv](vectors.tsv) contains all 169 pairs of
decoded type tags 0..12. On the Rust side both fork Debug and Display
match 169/169. The selected TCP convert function matches 144 and
returns UnsupportedIntegerType(12) with its frame intact on the other
25. Both observed B2 pairs fall in the latter group. The previous
packet has 13 U32/Reserved and 23 U64/Reserved failures. No other
pairs are claimed reachable from those frames. The 20 sink controls
fail each of ten writes on each observed pair, checking the returned
error bit and absence of later writes.

Runtime logs: [offline.log](offline.log). The prefix is read from
0x444d6d and concatenated with the recorded writes. The default format
engine, allocation, outer request text, owner and wire output are
outside this comparison. The sink models write_str with default flags
0x60000020. Only the reconstructed Rust runs natively.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e), locked offline dev profile and packet-local Rust harness.

```sh
set -eo pipefail
p=research/work-items/RE-012-i11360-client-certificate-maps/rpc-integer-display
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" | diff -u "$p/offline.log" -
```

Compared src/bincode-fork/src/error.rs SHA-256
78a3352d27cea656c234c04656d846ee7ddfa31b4011b072e61ba5a71040f066
and src/node115-tcp-bincode-error/lib.rs
8637f35b50e696ecf9b72c65d8d4c99cbe258c195098f5de1803066df41b0835.
This freezes the observed mismatch for this revision. For the TCP
owner, include Reserved at index 12 and retain 13 as an unsupported
boundary. Recompare the full matrix after that change. No production
edits, compiled comparison, masks, registration or gate requested.
Next trace the outer request diagnostic from 0x5a6b9af.
