# RE-001 #3925 · Vault clone receivers and one-key writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component vaults. ELF VAs. The [inventory](../RE-001-node115-vaults-binary-inventory/README.md)
excluded derived clones without text and left three user_states writers undecided.
These are owner recommendations under the [rules](../RE-001-node115-ownership-rules/rules.md)
for reconciliation against main c5f3ff7c9ff. The registry and gate counts are unchanged.

| Function | Interpretation | Rule and recommended owner | Strength |
| --- | --- | --- | --- |
| 0x51d10d0 | Clone of the full 184-byte value | R4 vaults | strong |
| 0x561de40 | Inlined clone inside one 208-byte row | R2b vaults | probable |
| 0x50f8a80 | Inlined clone inside the slice loop | R2b vaults | probable |
| 0x2940610, 0x44fad20, 0x4e0c820 | MessagePack field writers | R2 foundation/vendored-crates | strong |

## Establishing the value type

The replay starts with the JSON writer at 0x28ba160, observing each value
pointer alongside its literal key. For user_states, relationship and s it
interprets the field wrapper up to the key call or tail jump. The time field
uses two pointer loads. This identifies all 13 field starts independently
of the clone names. The material in [records.json](records.json) includes
the field offsets, exact FDE hashes, Rust body hashes and placement inputs.

The standalone function accepts the value pointer directly. Both row
functions preserve a 20-byte key and use a value at +24, giving the same
offsets after removing the prefix. All three allocate copies of name and
description at +32 and +56, select the map branch at +80, clone a set for
relationship tag 2 at +0 and carry through bytes +112 to +183. The replay
requires separate string storage, unchanged input, distinct handles returned by
the nested clones, exact row placement at index 3 and unchanged guard bytes.
The six cases per function cross three relationship tags with two map forms.
Labels for the tags and map types remain inferred. The 72-byte suffix is
a byte pattern for the copy test, with valid flags.

The Rust object bytes are from the [standalone clone](../RE-010-node115-vault-clone-51d10d0/README.md)
and [row clones](../RE-010-node115-exchange-state-clones/README.md).
Reusing those objects, the replay rechecks each SHA-256 and each of the
58 zero fields, computes binding − 4 − field VA and checks all 3,055 bytes
without masks. Bindings are the earlier packets' observed targets. Equality
depends on them. A single changed displacement in each field fails equality.
No new Rust build, link, unwind comparison or nested helper identity is claimed.

## Is user_states a one-key field writer?

All three functions write exactly the MessagePack fixstr byte 0xab and
user_states when names are enabled. With names disabled they write nothing.
They read only the map header, convert a wrapped, contiguous or empty ring or
a nonempty or empty tree to a nine-word iterator, and pass it to 0x220e980,
0x4168af0 or 0x52a3070 respectively. The callee is responsible for the
sequence. Each writer has two additional reserve calls, for one and eleven
bytes. With initial output lengths of one and capacities of 1, 2 or 64 the
probe visits every instruction in the three 415-byte FDEs. The functions
write no enclosing struct header and no fields of a follower. That is the
distinction required by R2. The map stride of 72 alone does not establish a
first-party receiver.

## Reproduction and limits

Run at the repository root with Python 3.14.10 and Capstone 5.0.7.

```sh
P=research/work-items/RE-001-i3925-vaults-clone-receivers
python3 -B "$P/replay.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the static replay. Use --write to regenerate
records. The existing x86_115 interpreter reads the target as data. Allocation,
copy, nested collection clones, reserve, collection serialization and individual
JSON field formatting are modeled. The writer probe covers the success path.
The fold processes one row, with remaining count one. No abort or unwind is
executed. The seven behavioral controls shift the name pointer, redirect the
final two flag loads in each clone and alter the first key byte in each writer.
