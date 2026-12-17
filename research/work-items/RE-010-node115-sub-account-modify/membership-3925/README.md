# RE-010 #3925 · Action 31 membership without a label

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 18d206ba1ed39861f970b5aa1d5939ac00741b82. MIT. Static only.

## Evidence

The [caller packet](../README.md) identifies the original sender and child.
In target.log the indirect call at ELF VA 0x2c03e05 resolves through
0x64e6a58 to 0x366b0d0. RDX points to the sender, RCX to the action copy.
The FDE covers [0x366b0d0,0x366b350). For the signed-minimum first word,
NEG overflows and JNO falls through to the lookup at 0x366b0fe.

A null result branches to 0x366b201. A non-null result supplies a pointer
and count at +8 and +16. The scan compares row+24 against action+24 using
16 and 4 byte loads, combines the equality masks and requires 0xffff.
It steps by 64. Exhaustion branches to 0x366b248. Both miss blocks store
0xeb as a little-endian word, then in memory order the sender at +2/+18
and child at +22/+38. On equality JO at 0x366b164 skips the rename stores
and reaches the 0x1a2 success tag at 0x366b30a.

## Reproduce

From repository root with GNU binutils 2.42 and stable Cargo/rustc 1.97.1.
The worker's preflight ran make doctor verify and make index fde-index.

```sh
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b"
cargo +stable -V; rustc +stable -V
objdump -V | head -1; readelf --version | head -1
grep 0x366b0d0 work/index/node-115-fde.tsv
readelf -rW "$b" | grep '064e6a58 '
for span in 2c03dc5:2c03e0b 366b0d0:366b16a 366b201:366b280 366b30a:366b324; do
  objdump -Mintel -d --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b"
done
export CARGO_TARGET_DIR="$PWD/work/w8-membership/build"
cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml --test membership_115 -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml
```

The test alone at e1f94a8595da64f6a3bf0825cae0a3803d403eec fails to
import the new function (before.log). The vaults sources were unchanged
on refresh. Temporarily replacing `row.address == child` in child_index
with `row.address[..16] == child[..16]` produced false success at byte 16
(negative.log). Restoring full equality passes both tests (after.log)
and 49 crate tests (suite.log, running and result lines). Logs trim trailing
whitespace and replace absolute checkout paths with <repo>.

## Scope

The new function in src/vaults/src/sub_account.rs takes the already selected
master's rows. It shares the first-match scan with rename. The 42 bytes model
only observed error stores. Dispatch already models both identities separately
and remains unchanged. No wire layout, full enum ABI, byte match, runtime
equivalence or gate credit claimed. Next verify the master-to-rows lookup
at 0x4717a10 against the tracker layout.
