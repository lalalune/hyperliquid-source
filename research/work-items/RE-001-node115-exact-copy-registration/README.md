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

A window reuses the source entry of its source window unchanged.
When the closest source window is itself a reused body, `origin` names an original build of the same body if
the registry has one. No new code was compiled for this packet, and no byte of a copy was used as source.

Relocation rows are the source window's rows. Many source bodies have operands filled for their own address, so
their rows omit those fields; the missing ones come from decoding the source window and carry
`filled_in_source`. Such operands are wrong at the copy's address and count as unequal bytes.

### Operand fields filled from the source window

`placed()` in `search.py` then fills the fields that reach the source window's own referent. The value is
the source window's operand as #115 links it, moved by the distance between the two windows. A field that
names the same offset inside its own function keeps the source window's value. Fields whose referents
differ keep the compiled bytes, including equivalent referents at other addresses and relaxed GOTPCRELX
fields. The fill is the `RE-002-node115-deps-wave-copies` method. No byte of the copy goes into the body,
and outside the filled fields the body is the compiled one.
`--register` fills every record it writes. `--fill GROUP` fills the registered records without a new search.
Filled bodies are written to `placed-strict.bin` and `placed-differing.bin`. Each such record keeps the compiled
excerpt under `compiled_source` and lists the filled offsets in `filled_fields`. `--check` rebuilds every
filled body from the compiled one. It requires every other byte to be unchanged, and rejects each first
filled field moved by +8.

A window that another packet re-sourced in place under its own evidence (same id, extent and digest) is kept
as it is. Its record also stays as it was, filled or not, because the archived row names the record's body and
relocations. `--register`, `--fill` and `--place` write neither, even if the search now lists the function in the
other group, and `--check` accepts that the packet which compiled the record's body has rebuilt that file since. The
first one was `node115-dcopy-3c6f090`, the Bridge2 `collect_seq` rebuild of
RE-001-i3917-bridge-dispatcher-helpers. An hourly `--register` had overwritten it with the RE-010 source. It is
restored here from 6c8f24d1d6. Relocation packets such as RE-009-i3910-storage-relocations-wave5 place some fields of
a filled copy and leave others open. The test accepts such a window when its open fields are also open in the copy,
every other byte equals the target, and no equal byte is lost.

| Group | Records | Bytes | Raw-equal, compiled body | Raw-equal, filled | Filled fields (windows) | Raw-equal windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| strict | 1,444 | 661,133 | 606,694 | 637,662 (+30,968) | 8,302 (1,223) | 27 → 370 |
| differing | 1,787 | 1,036,975 | 948,609 | 985,774 (+37,165) | 9,834 (1,216) | 0 → 0 |

The filled fields are 5,651 + 4,824 GOT loads, 2,048 + 2,436 calls (`.text` and `.plt`) and 603 + 2,574 PC32
data fields (strict + differing). The 23,471 bytes of strict copies that remain unequal are fields whose
referent is an equivalent function or object at another address.

`FROZEN` in `search.py` lists seven copies that other packets freeze with their compiled source and byte
counts. RE-004-node115-qty-aggregate-ratio freezes 0x5afb3b0, RE-004-i3908-b16-token-flag-maps 0x54c8980
and RE-004-i3908-b5-prices-at-precision 0x5a00b00 and 0x5a00cc0. RE-004-node115-wei-two-leg-settle freezes
0x55debb0, and test_collections_peer_relocations_115 freezes 0x5bd0470 and 0x4529a30. These keep the
compiled body until those packets accept the filled one.

The FROZEN records lead `strict.json` and `differing.json`, by address; the others keep the search order.
RE-004-node115-wei-two-leg-settle and RE-004-i3908-b5-prices-at-precision name their copy by its record index
(`canonical_window.pointer`), and every rerun used to move those indices (c720160c92 and the rerun of #12388
re-pointed them by hand). The order is now `strict` 0x4529a30, 0x5afb3b0, 0x5bd0470 and `differing` 0x54c8980, 0x55debb0,
0x5a00b00, 0x5a00cc0 at records 0 to 3; `--check` requires it.

Other packets have the same problem without being in that list. One that replaces a copy archives its registry
row (`prior_candidate`), and that row names the record by index and the filled body by offset. By 2026-12-25 reruns
had moved the records under 23 such rows, which now point at `RE-001-node115-exact-copy-archive`. So `--register` and
`--fill` no longer move anything: a record keeps its index, a new one goes to the end, and `placed-*.bin` only
grow. A record whose function another packet has taken stays too, marked `replaced`. It has no window and does
not count in `summary` or in the tables here. The same holds for the old record of a copy that moved between
`strict` and `differing`; its window is in the other shard. The test requires a window over the function of every
record marked `replaced`.

## Owners

`owners.py` places each copy by its own evidence and falls back to the source window's owner only when there
is none. `owner_rule` and `owner_evidence` in each record say which applied.

0. `reviewed`: `REVIEWED` in `owners.py`, keys and caller chain checked by `search.py --check`. Nine copies of one
   573-byte two-key JSON serializer: the vaults window 0x4d7f170 loads the keys f and b. Six copies load s and n,
   and their callers lead to the book serializers 0x23f93d0, 0x23f91c0, 0x38ce3e0, 0x38ce1d0, 0x5914780 and
   0x5914090 (orderbook). Three load e and t and lead to the staking serializers 0x276fba0, 0x4226880 and
   0x593e940 (CValidatorStakes). They had inherited vaults or l1-shared.
0. `own-name`: `NAMED` in `owners.py`, applied with `--place` and checked by `search.py --check` against the
   copy's own loads. 38 copies had inherited serialization from bincode-fork or newtype-forwarder source windows
   but are not codecs. 22 are `deserialize_newtype_struct` forwarders that load another type name (Oid,
   BridgeEpoch, TokenName, ScaledVlm, RawVlm, FpDecimal, Pdi, Round, NRounds, CSigner, MaxLeverage, RawLeverage);
   each goes to the component the registry already uses for that type. 11 are the 47-byte `<&Enum as Debug>`
   body, placed by the first entry of the variant-name pointer table they index: h2 `UserError`, `Initiator`,
   frame `Kind` and hpack `NeedMore` (vendored-crates), `std::io::ErrorKind` (rust-std), and the order `Tif`
   (action-wire). 5 are exact copies of `<&&str as Debug>` and `<&Utf8Error as Debug>` whose source windows now
   carry rust-core. No byte credit changes.
   Five unit-enum decoders (kind `decoded-variants`) are placed by the variant names their name visitor loads:
   0x14bcbe0 and 0x467f590 read `Chain` (constants), 0x3d4f010 reads `BoleOperation` (exchange), 0x28dca60 and
   0x46aefe0 read `SignatureTrackerName` (action-wire). A `--register` run on 2026-12-25 had put the two `Chain`
   decoders back to the owner of their source window, because the records did not hold the reviewed owner.
0. `recorded-move`: the last row for the copy in `moved-windows.tsv` of
   [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md), used only when the rules below give another owner.
   Every rerun of `--register` used to place each copy again without reading that table, so reviewed moves disappeared. On
   2026-12-25, 13 windows had their old owner back: 0x4210800, 0x43cb780, 0x43cc970, 0x43cc2d0, 0x44fa5c0, 0x44fc880, 0x5b691e0,
   0x26a4e10, 0x50dd6e0, 0x50df110, 0x2abfc90, 0x2ca3ab0 and 0x154f790 (its move had no row; it has one now). The record of
   0x277eab0 also held the old owner, so the next rerun would have moved it. `--place` restored all 14. `--check` requires the
   recorded owner, except where `reviewed` or `own-name` applies. No body, extent or byte credit changes.
1. `own-type`, `own-location`, `crate-location`: a proved row of
   [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) that rests on the copy's own
   type string or panic Locations.
4. `vtable`: the first-party methods of every vtable that holds the copy belong to one component.
5. `callers`: every function that references the copy and has a known first-party owner has the same one.
   Copies of foundation, serialization, l1-shared and constants code skip this rule: their callers show who
   uses a container or codec, not who owns it.
6. `inherited`: nothing of the above.

Windows of this packet are not evidence for each other. Copies of dependency code keep the dependency tag
(`dependency`); their component is only the research allocation. Callers are weak evidence: in that packet's
hold-out, shared callers named the right component in 1,880 of 2,657 first-party cases. The first registration
(166a594cb0, e98285d373) inherited every owner; 0x38ee2a0 was wrong there (node-runtime, now abci).

## Result

`strict.json` holds 823 exact copies, 222,966 bytes, 203,217 raw-equal. The search had 113,406 registered windows as input. It also found 90 functions (22,262 B) whose only registered twins are unmatched themselves (the source body differs outside operand fields). They are listed under `rejected` and not registered. Other packets registered 0 of the functions between the search and this registration; those were dropped.

Shard `research/byte-windows/exact-copies.json`, ids `node115-xcopy-*`.

57 of the windows have another owner than their source window. Rules: inherited 355, dependency 377, crate-location 1, callers 68, vtable 6, own-name 13, owner-audit 3.

| Owner (component/dependency) | Windows | Bytes |
|---|---:|---:|
| node-runtime | 92 | 33,366 |
| foundation/rust-core | 120 | 26,111 |
| foundation/vendored-crates | 120 | 24,718 |
| action-wire | 72 | 17,940 |
| foundation | 47 | 11,988 |
| storage | 16 | 10,604 |
| storage/rust-core | 29 | 9,904 |
| bridge | 16 | 8,960 |
| risk | 22 | 8,163 |
| fees | 12 | 7,942 |
| exchange | 26 | 7,380 |
| l1-shared | 22 | 7,263 |
| abci | 31 | 6,837 |
| consensus | 33 | 6,164 |
| foundation/rust-alloc | 17 | 5,419 |
| dex-registry/vendored-crates | 4 | 3,496 |
| transport | 15 | 2,944 |
| evm-rpc/vendored-crates | 16 | 2,853 |
| orderbook | 10 | 2,752 |
| foundation/rust-std | 15 | 2,582 |
| action-dispatch | 8 | 2,490 |
| exchange/rust-alloc | 6 | 1,959 |
| bridge/rust-alloc | 3 | 1,460 |
| staking | 4 | 1,293 |
| assets | 3 | 994 |
| serialization | 4 | 978 |
| node-runtime/rust-core | 5 | 902 |
| node-runtime/vendored-crates | 1 | 796 |
| dex-registry | 1 | 777 |
| risk/rust-alloc | 2 | 738 |
| transport/vendored-crates | 12 | 595 |
| abci/rust-core | 1 | 541 |
| evm/vendored-crates | 17 | 510 |
| info-api | 3 | 384 |
| action-wire/rust-core | 4 | 328 |
| evm | 2 | 208 |
| transport/rust-core | 3 | 149 |
| action-wire/vendored-crates | 2 | 144 |
| orderbook/rust-core | 1 | 104 |
| exchange/rust-core | 1 | 71 |
| abci/vendored-crates | 1 | 71 |
| constants | 1 | 47 |
| storage/vendored-crates | 2 | 24 |
| abci/rust-std | 1 | 17 |

### Copies whose callees or data differ

`differing.json` holds 1,169 functions, 392,839 bytes, 359,965 raw-equal. They have the same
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

124 of the windows have another owner than their source window. Rules: dependency 454, inherited 543, callers 108, vtable 3, reviewed 9, own-name 25, enum-names 24, own-type 3.

| Owner (component/dependency) | Windows | Bytes |
|---|---:|---:|
| foundation/vendored-crates | 288 | 60,901 |
| action-wire | 77 | 43,642 |
| action-wire/vendored-crates | 11 | 38,676 |
| foundation | 107 | 31,608 |
| bridge | 49 | 29,307 |
| abci | 92 | 22,596 |
| fees | 38 | 18,009 |
| assets | 59 | 16,693 |
| risk | 32 | 14,168 |
| node-runtime | 34 | 10,882 |
| l1-shared | 20 | 10,496 |
| exchange | 38 | 10,022 |
| dex-registry | 21 | 9,477 |
| consensus | 50 | 8,359 |
| orderbook | 20 | 7,713 |
| foundation/rust-core | 59 | 7,657 |
| storage/rust-core | 22 | 7,513 |
| evm-rpc/vendored-crates | 21 | 6,662 |
| abci/rust-std | 4 | 6,226 |
| dex-registry/vendored-crates | 11 | 6,075 |
| staking | 10 | 4,234 |
| abci/rust-core | 7 | 2,978 |
| storage | 5 | 2,598 |
| exchange/vendored-crates | 8 | 2,375 |
| action-wire/rust-core | 17 | 2,263 |
| foundation/rust-alloc | 7 | 1,878 |
| transport | 6 | 1,614 |
| exchange/rust-alloc | 4 | 1,608 |
| info-api | 4 | 907 |
| abci/vendored-crates | 2 | 760 |
| action-dispatch | 12 | 674 |
| risk/rust-alloc | 2 | 618 |
| serialization | 1 | 599 |
| abci/rust-alloc | 2 | 590 |
| orderbook/rust-alloc | 1 | 531 |
| storage/rust-alloc | 1 | 370 |
| transport/vendored-crates | 11 | 354 |
| evm | 3 | 331 |
| foundation/rust-std | 6 | 329 |
| exchange/rust-core | 1 | 250 |
| evm-rpc | 1 | 124 |
| vaults | 1 | 120 |
| orderbook/vendored-crates | 4 | 52 |

## Limits

- An exact copy has the same machine code and reaches the same things. That shows one source and one
  instantiation, or instantiations that compile identically. The second case is why labels say "copy of" and
  quote the source window's label as the source window's, not the copy's.
- A copy is as strong as its source window. If that window is layout-equivalent or has an inferred name, so
  is the copy.
- Component and dependency are placements with the evidence named in each record, not ownership proofs.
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
python3 $P/search.py --fill strict        # also part of --register; writes placed-strict.bin
python3 $P/search.py --fill differing
python3 $P/search.py --check strict
python3 $P/search.py --check differing
python3 -m unittest tests.test_exact_copy_registration_115 -v
```

Python 3.12 and capstone 5.0.7. `offline.log` has the output. A later search gives other counts once other
packets register or remove windows.

`--register` and `--fill` rewrite `placed-strict.bin` and `placed-differing.bin`. The shards point into them,
so commit both with `strict.json`, `differing.json` and `MANIFEST.sha256`.
