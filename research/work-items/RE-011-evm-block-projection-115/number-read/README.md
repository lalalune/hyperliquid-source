# RE-011 #3922 · Number-only block requests and the absent block response

EVM JSON-RPC, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `62093a1469a6071d0364ec3e142564d6344d6568`. Static ELF VAs.
Independent MIT Rust in src/evm-rpc/src/{handlers,block_read}.rs and
tests/handlers_and_routing.rs. No dependency changes.

## Reproduce from root

```sh
p=research/work-items/RE-011-evm-block-projection-115/number-read
python3 -B "$p/../verify.py"
python3 -B research/work-items/RE-011-node115-storage-selector-parse-boundary/verify.py --target artifacts/node/115/hl-node
python3 -B "$p/replay.py" | diff -u "$p/target.log" -
cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
cargo test --offline --locked --release --manifest-path src/evm-rpc/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use ordinary Python assertions. target.log records Capstone, FDE ranges,
selected bytes and two rejected mutations (pending routed to head and changed
null literal). The parent verifier binds method registration, poll slots and
response calls. The storage selector verifier binds GOT 0x64dfae0 and number
text tags. tests.log records versions and both local profiles with the crate
lockfile. For before.log apply just this commit's test addition at baseline and
append `--test handlers_and_routing block_number_archive_routes` to the debug run.

## Evidence and result

The positional branch of eth_getBlockByNumber calls 0x2d10a60 at 0x2d05b37,
then 0x1d6b1f0 and 0x26e9e00. At 0x26e9e42 the decoded span goes straight to
0x143e0e0 via 0x64dfae0. Success tag 8 copies two words. This path skips
the storage BlockId hash diversion even for 64 leading-zero-padded hex digits.
The outer poll saves those words across the Boolean parse. The registered
0x2a24880 poll supplies the captured height after 0x2a06710, then calls
0x2a0b330. The latter copies the selector into its child at +32.

The synchronous backend now shares height selection with the async reader.
The 0x6012b4 table routes modes 0/1/2 to captured height, 3 to zero,
5 to explicit height and 4 to the no-read branch. 0x2a0c265 sets tag 2.
Unlike suspension (4) or failure (3), tag 2 at 0x2a0b59a skips projection
and reaches the 0x3c0-byte result copy. The envelope writer at 0x260ad46
emits four bytes from 0x459f48 for this tag instead of calling 0x299e250.

Eight of sixteen synthetic HTTP cases disagreed before, zero after.
Both Boolean views cover all names, ordinary and padded height one and
an absent maximum height. Absent explicit height uses the existing fixture
store miss policy. The greatest fixture key models the captured head.
No claim about actual archive misses, named parameter decoding, malformed
Boolean behavior, other BlockId users, full serialization or binary equality.
No compiled comparison, masks, registration or gate requested. Next trace
transaction selection by number and index through the same reader.
