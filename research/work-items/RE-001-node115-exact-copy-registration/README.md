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

`strict.json` holds 778 exact copies, 207,209 bytes, 188,725 raw-equal. The search had 111,959 registered windows as input. It also found 93 functions (22,840 B) whose only registered twins are unmatched themselves (the source body differs outside operand fields). They are listed under `rejected` and not registered. Other packets registered 0 of the functions between the search and this registration; those were dropped.

Shard `research/byte-windows/exact-copies.json`, ids `node115-xcopy-*`.

| Owner (component/dependency) | Windows | Bytes |
|---|---:|---:|
| node-runtime | 109 | 41,203 |
| foundation/vendored-crates | 120 | 24,718 |
| foundation/rust-core | 97 | 19,432 |
| action-wire | 75 | 17,667 |
| consensus | 39 | 11,983 |
| storage | 21 | 11,385 |
| storage/rust-core | 29 | 9,904 |
| fees | 12 | 7,942 |
| bridge | 12 | 7,512 |
| foundation | 40 | 7,453 |
| abci | 22 | 6,518 |
| risk | 18 | 5,326 |
| foundation/rust-alloc | 16 | 4,055 |
| exchange | 14 | 3,743 |
| dex-registry/vendored-crates | 4 | 3,496 |
| evm-rpc/vendored-crates | 16 | 2,853 |
| orderbook | 8 | 2,718 |
| foundation/rust-std | 15 | 2,582 |
| action-dispatch | 7 | 2,205 |
| transport | 12 | 2,072 |
| l1-shared | 15 | 1,849 |
| serialization | 17 | 1,815 |
| exchange/rust-alloc | 4 | 1,752 |
| bridge/rust-alloc | 3 | 1,460 |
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

### Copies whose callees or data differ

`differing.json` holds 1,140 functions, 361,838 bytes, 331,300 raw-equal. They have the same
instructions as a matched window, but at least one callee or data referent is not equivalent. They are other
instantiations of the same code, or the same code over other names and tables. The project owner decided on
2026-12-17 that one compiled body reused for such copies counts as raw-equal (#11355). `differing_fields` lists
every differing field as field offset, source referent, copy referent. The labels give up to eight of them and
say that the concrete type is not established. They do not repeat the source window's type name.

This covers every entry of `rule_h_withheld` in the four RE-010 action-wire packets that no other packet had
registered (counts in `offline.log`, `--withheld`).

Two of these replace windows of [RE-007-node115-risk-mark-collect](../RE-007-node115-risk-mark-collect/README.md):
0x2a15d80 (554 B) and 0x2a17750 (432 B) were registered as extent mismatches against a rebuild of 543 and
690 B. They are the `StackJob::execute` bodies of rayon-core that RE-002-i3929-dep-coverage-wave3 already
matched at other addresses. Two referents differ: the join closure (0x2951bf0 here) and the `JobResult`
drop glue (0x29ecd50 here). Both windows now count as vendored-crates, rayon-core.

Shard `research/byte-windows/exact-copies-differing-callees.json`, ids `node115-dcopy-*`.

| Owner (component/dependency) | Windows | Bytes |
|---|---:|---:|
| foundation/vendored-crates | 266 | 60,170 |
| action-wire | 99 | 46,543 |
| action-wire/vendored-crates | 11 | 38,676 |
| bridge | 43 | 25,858 |
| abci | 97 | 22,341 |
| fees | 29 | 17,513 |
| assets | 46 | 15,529 |
| consensus | 66 | 14,974 |
| dex-registry | 24 | 11,601 |
| risk | 25 | 10,839 |
| node-runtime | 29 | 10,077 |
| exchange | 39 | 9,594 |
| foundation/rust-core | 57 | 7,559 |
| storage/rust-core | 22 | 7,513 |
| foundation | 77 | 7,186 |
| l1-shared | 17 | 7,043 |
| evm-rpc/vendored-crates | 21 | 6,662 |
| abci/rust-std | 4 | 6,226 |
| dex-registry/vendored-crates | 11 | 6,075 |
| storage | 31 | 4,621 |
| transport | 11 | 4,219 |
| abci/rust-core | 7 | 2,978 |
| staking | 8 | 2,877 |
| exchange/vendored-crates | 8 | 2,375 |
| orderbook | 10 | 2,061 |
| foundation/rust-alloc | 7 | 1,878 |
| exchange/rust-alloc | 4 | 1,608 |
| serialization | 26 | 1,354 |
| vaults | 2 | 1,146 |
| info-api | 4 | 907 |
| abci/vendored-crates | 2 | 760 |
| action-dispatch | 12 | 674 |
| risk/rust-alloc | 2 | 618 |
| abci/rust-alloc | 2 | 590 |
| storage/rust-alloc | 1 | 370 |
| transport/vendored-crates | 11 | 354 |
| exchange/rust-core | 1 | 250 |
| foundation/rust-std | 1 | 97 |
| orderbook/vendored-crates | 4 | 52 |
| evm | 2 | 50 |
| action-wire/rust-core | 1 | 20 |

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
python3 $P/search.py --check differing
python3 -m unittest tests.test_exact_copy_registration_115 -v
```

Python 3.12 and capstone 5.0.7. `offline.log` has the output. A later search gives other counts once other
packets register or remove windows.
