# RE-010 #3924: create-sub-account handler, timed router copy

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.
Independent MIT Rust in [create.rs](create.rs). Task: issue #3924, component `action-dispatch`.

One complete FDE, 2,246 bytes, first-party: `0x5342e30..0x53436f6`, the timed router's
create-sub-account handler. Its recording copy `0x5343700` (2,621 B) is built from the same source
but does not match yet; it is not registered. The direct copy `0x285c7e0` is not compared here.

## What the code shows

The [earlier semantic packet](../RE-010-node115-sub-account-handlers/README.md) describes the
callees. This packet rebuilds the caller itself.

- `0x366aca0` (GOT `0x64e6a40`) derives the new address from the owner and the clock at +0x60.
  A key already in the map at +0x968 returns error 0xe7 with that address. The map lookup is
  indexmap 2.7.1 `get_index_of`: no entries means no, one entry is compared in place, and more use
  the hash `0x4ef4560` and the table probe `0x4eff000`.
- `0x4716880` looks up the owner's rows at +0x3c58. `0x5ab7f60` folds the volume over
  `once(owner).chain(rows.flatten().map(child))` from seed 0.
- The name is copied without an overflow check and passed with the volume and the clock to
  `0x366a620` (GOT `0x64e6a48`). Its Ok value is the appended 64-byte row: name, child, owner.
  The error copy into the reply follows that row's fields.
- `0x3c18260` (GOT `0x64e6a50`) reads the fee settings of the owner and of the child. Derived
  equality compares the 0x78-byte settings field by field: the factor at +0x70 first, then five
  doubles, then the optional group whose `NonZeroU32` at +0x68 is the presence niche. If they
  differ, the owner's settings are written to the child's entry of the map at +0x888.
- Entries for the child are created in the maps at +0x968 and +0x3f0 (`or_default`).
- When the context tag at +0 is 1, `0x421dc00` computes the event hash. The timed router keeps no
  event log, so the hash and the event are dropped and only the name is freed.
- The reply is tag 7 with the child address at +1.

## Levers found

- The address type hashes its 20 raw bytes with `Hasher::write`, without a length prefix, as the
  node's `0x4ef4560` does. The `Hash` impl must be `#[inline]`. Otherwise the key pointer reaches the
  hash through a call whose argument is only `captures(address)`, and every map key gets a copy.
- The hash is passed by value to the log and on to the record closure. A closure that captures it
  shares its 32-byte slot with earlier temporaries (frame 0x208 instead of 0x228).
- `or_default` stays a call in the node. The probe keeps that boundary with an `#[inline(never)]`
  generic wrapper. The +0x888 map has a second reader in the probe, so its table probe stays out
  of line and its `entry` is inlined. The +0x3f0 map has no other reader, so its `entry` stays a call.
- The fold, the row lookup and the event hash are stand-ins that keep the call boundary.

## What is compared

- Text: the exact FDE extent. With each of the 23 operands set to its stated address, all 2,246
  bytes equal the node. 2,159 bytes are equal before placement.
- Operands: direct callees must be FDE starts; GOT slots are checked by content. In one build a
  function symbol may stand for one address only.
- CIE, CFI and the exception table equal the node.
- Each router copy is compiled on its own (`--cfg timed`, `--cfg recording`).

## Recording copy, open

`0x5343700` (2,621 B) equals the node in size and in all but one place: the 32-byte copy of the
hash into the record lands after the clock in the node, with the upper half stored first. The
rebuilt copy stores it after the two addresses, or before the clock. More than 100 builds of the
record closure were tried (capture modes, field and literal orders, hash types). None moved it to
the node's position while keeping the timed copy equal. It is not registered.

## Assumptions

- Names are chosen here. They are not symbols from the node.
- State fields not read by the handler are padding. The layout of the fee settings, the 64-byte
  row and the event record is inferred from the offsets that the code reads and writes.
- Callee bodies are stand-ins or undefined symbols that keep the call boundary. Their bodies are not
  compared here.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and the vendored dependencies in [harness](harness/)
(indexmap 2.7.1, hashbrown 0.15.2, chrono 0.4.38, tikv-jemallocator 0.6.0; path sources only).
The verifier reuses `RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-create-sub-account
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_create_sub_account_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
