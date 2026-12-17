# RE-005 #3911 transport status option errors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before at e1f94a8595da64f6a3bf0825cae0a3803d403eec with the new test only.
After on d0bbc0289fe4dbe3cc38b5582dc457c49d9ef3f6 plus this patch.
The refresh left src/net-utils and src/bincode-fork unchanged.

## Evidence

Rechecked the parent packet's 5aac7c0.gnu.txt and 5aabd20.gnu.txt ranges
with GNU objdump 2.42. Addresses are ELF VAs. In response arm 2,
0x5aac85e loads a byte and advances the cursor before testing 0 and 1.
At 0x5aaca7f the other values produce error 5, with the original marker
at output+12, name 0x917481 (52 bytes) and range 0x451270 (0 through 1).
Marker 1 calls 0x5aabd20 at 0x5aac886. After four u64 reads the byte at
0x5aabe09 has the same domain. Its rejection at 0x5aabf14 instead uses
0x9173df (50 bytes). The parent forwards inner failure at 0x5aac8b3.
See target.txt for the raw names, range and unwind extents.

The transport decoder lost this distinction by using generic Option twice.
src/net-utils/src/gossip.rs now handles the status marker locally and
projects the existing bincode_fork::de::GossipStatusWire for the round.
The base already rejected invalid tags and charged correctly. The change
restores field-specific UnexpectedVariant data.

## Reproduce from repository root

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
grep -E '^0x(5aabd20|5aac7c0)' work/index/node-115-fde.tsv
for pair in 917481:9174b5 9173df:917411 451270:451280; do
  objdump -s --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
objdump -d -Mintel --start-address=0x5aac7c0 --stop-address=0x5aacc22 "$b"
objdump -d -Mintel --start-address=0x5aabd20 --stop-address=0x5aabf7a "$b"
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test gossip_status_tags -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/net-utils/Cargo.toml --test transport_integration gossip_rpc_response_exact_node115_wire_bytes -- --exact
```

Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), default test profile.
Raw test excerpts in before.txt (2 failures at marker 2) and after.txt
(2 passes plus the existing wire fixture). Each level checks markers
2..=255 at the exact charge and one below, missing input, cursor position
and legal alternatives. Static target analysis only. No ABI, compiled-byte
comparison, execution or gate claim. The separate ClientBlocks Result
error context remains to be checked in transport.
