# RE-001 #11355: node #115 copies of functions that already match

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the ELF is read, never executed.

Question: which unregistered functions have the same body as a function that already has a matched window, and
do their callees and data agree too?

## Method

`search.py --search` takes every complete `.text` FDE of at least 12 bytes that no aligned window covers. It
zeroes the rel32 and RIP-relative disp32 fields and looks for a registered complete-FDE window with the same
size, the same remaining bytes and the same field positions. The compiled source body of that window must
compare relocation-qualified both with its own window and with the copy.

`equiv.py` then follows every field of both functions. Two referents are equivalent when they are

- the same address, or the same offset inside the two functions;
- two functions with equal bytes outside their own fields, whose fields are again equivalent, six levels deep;
- two GOT slots or pointer words whose relocated targets are equivalent;
- two jump tables whose entries land on the same offsets of the two functions;
- two read-only data objects with equal bytes and equivalent relocated words. An object ends at the next
  address that a LEA or a relocated word names. A load is compared over its operand size.

Distinct objects in `.data` or `.bss` are never equivalent. #11355 asks for two levels. A first
run at two levels accepted 831 pairs; 4 of those pairs (3,457 B) differ at the third level and no more at
levels four to six, so the search uses six.

A window reuses the source entry of its source window unchanged, with that window's component and dependency.
When the closest source window is itself a reused body, `origin` names an original build of the same body if
the registry has one. No new code was compiled for this packet, and no byte of a copy was used as source.

Relocation rows are the source window's rows. Many source bodies have operands filled for their own address, so
their rows omit those fields; the missing ones come from decoding the source window and carry
`filled_in_source`. Such operands are wrong at the copy's address and count as unequal bytes.

## Result

`strict.json` holds 773 exact copies, 205,958 bytes, 187,556 raw-equal. The search had 111,931 registered windows as input. It also found 93 functions (22,840 B) whose only registered twins are unmatched themselves (the source body differs outside operand fields). They are listed under `rejected` and not registered. Other packets registered 2 of the functions between the search and this registration; those were dropped.

Shard `research/byte-windows/exact-copies.json`, ids `node115-xcopy-*`.

| Owner (component/dependency) | Windows | Bytes |
|---|---:|---:|
| node-runtime | 108 | 41,048 |
| foundation/vendored-crates | 120 | 24,718 |
| foundation/rust-core | 98 | 19,587 |
| action-wire | 75 | 17,667 |
| consensus | 39 | 11,983 |
| storage | 21 | 11,385 |
| storage/rust-core | 29 | 9,904 |
| bridge | 15 | 8,972 |
| fees | 12 | 7,942 |
| foundation | 40 | 7,453 |
| abci | 22 | 6,518 |
| risk | 18 | 5,326 |
| foundation/rust-alloc | 16 | 4,055 |
| exchange | 14 | 3,743 |
| dex-registry/vendored-crates | 4 | 3,496 |
| evm-rpc/vendored-crates | 16 | 2,853 |
| orderbook | 6 | 2,582 |
| foundation/rust-std | 15 | 2,582 |
| transport | 12 | 2,072 |
| l1-shared | 15 | 1,849 |
| serialization | 17 | 1,815 |
| exchange/rust-alloc | 4 | 1,752 |
| action-dispatch | 4 | 1,090 |
| assets | 3 | 994 |
| node-runtime/vendored-crates | 1 | 796 |
| risk/rust-alloc | 2 | 738 |
| transport/vendored-crates | 12 | 595 |
| abci/rust-core | 1 | 541 |
| evm/vendored-crates | 17 | 510 |
| info-api | 3 | 384 |
| staking | 1 | 312 |
| transport/rust-core | 3 | 149 |
| action-wire/vendored-crates | 2 | 144 |
| node-runtime/rust-core | 2 | 140 |
| orderbook/rust-core | 1 | 104 |
| abci/vendored-crates | 1 | 71 |
| constants | 1 | 47 |
| storage/vendored-crates | 2 | 24 |
| abci/rust-std | 1 | 17 |

## Limits

- An exact copy has the same machine code and reaches the same things. That shows one source and one
  instantiation, or instantiations that compile identically. The second case is why labels say "copy of" and
  quote the source window's label as the source window's, not the copy's.
- A copy is as strong as its source window. If that window is layout-equivalent or has an inferred name, so
  is the copy.
- Component and dependency are inherited. They are not a separate ownership proof.
- Absolute and thread-pointer immediates are outside the fields and are compared as plain bytes.

## Correction to an earlier packet

[RE-004-node115-rule-h-retire](../RE-004-node115-rule-h-retire/README.md) removed 0x5afb3b0 because "its panic
Location table at 0x64bc890 names `l1/src/bridge2.rs`". It read 64 bytes there. A Location is 24 bytes, and
the bridge2.rs entry belongs to the next object. The two Locations that 0x5afb3b0 uses (0x64bc7e8 and
0x64bc890) are `l1/src/qtys/mod.rs:831:1` and `:833:1`, the same as in 0x22f0280. It is registered here as an
exact copy. That packet's other 38 verdicts are not reviewed here.

## Reproduce

```sh
P=research/work-items/RE-001-node115-exact-copy-registration
python3 $P/search.py --search             # about two minutes; ignores this packet's own windows
python3 $P/search.py --withheld
python3 $P/search.py --check strict
python3 -m unittest tests.test_exact_copy_registration_115 -v
```

Python 3.12 and capstone 5.0.7. `offline.log` has the output. A later search gives other counts once other
packets register or remove windows.
