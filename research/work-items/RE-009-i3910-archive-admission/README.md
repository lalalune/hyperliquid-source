# RE-009 #3910 · Archive list layout and transaction hash initialization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only the independently built Rust code ran. All inputs to executable tests
were synthetic. The original ELF was read as data.

## The two observable differences

At `0x52818e0` the authorization list walker advances by 128 bytes.
The [six-field writer and destructor](../RE-009-i3910-alt39/) independently
support the same stride. The [old Rust reader](INPUTS.sha256) immediately
converted each record into a 136-byte Alloy value. The
[transaction module](../../../src/node115-db/archive-block/transaction.rs)
now retains each wire record through deserialization and reserialization.
Fields in writer order have offsets 0, 104, 96, 124, 32 and 64. The release
path of the independent compiler probe changes from 644 to 637 bytes.
The [paired comparison](paired.log) reproduces the earlier
[object and frame records](../RE-009-i3910-alt39/layout.json) with digest
`4d62e0c41fa6472c185bd397a33033374a09b5309bc1f7efa7f2ed3007d4c215`.
The 637-byte result is already counted by that packet.

This changes a public Rust field in the unpublished archive crate.
`TxEip7702Wire::authorization_list` is now a vector of
`SignedAuthorizationWire`. Callers constructing it from Alloy authorizations
can map `SignedAuthorizationWire::from` over borrowed elements. Conversion to
the Alloy transaction consumes this vector and preserves its order. The
record keeps the integer parity encoding. No parity or signature checks
are added here.

In each arm of `0x176d6c0` the returned transaction has the hash bytes and
the populated state. The [five paths](../RE-009-i3910-wire40/) and
the [implementation](../../../src/node115-db/archive-block/checked.rs)
use different mechanisms for this state. Conversion of a concrete
`Signed<T>` to the Alloy envelope forces its hash through `into_parts`.
The old conversion from a typed transaction left the hash lazy. A
[delegating counter](../../../src/node115-db/archive-block/tests/admission.rs)
preserves the cache, checks the digest against the encoded transaction and
counts fallback computations on two reads. All five now return zero. A
fresh uncached control returns one. The [negative control](../RE-009-i3910-wire40/negative.log)
detected one in every arm before the change. The correspondence of the
five setter addresses is still unresolved. These tests do not establish
whole-function identity or an identical allocator call sequence.

## Behavioral checks

The comparison covers named and positional MessagePack and list lengths
0, 1, 2, 127, 128 and 256. It checks every parity byte and the converted
Alloy fields. The two readers agreed on every proper prefix and single
low-bit mutation of the 411- and 575-byte two-entry examples. This is
986 truncations and 986 changes. The [archive feature log](archive40linked.log)
records 49 passing tests with async reader and index, then 38 with defaults.
The [integrated tests](../RE-009-i3910-native-join/linux-40a.log) include
both configurations again. These counts overlap.

The first [object extraction](author40.log) lacked the repository tools
on the Python path. The [extraction](extraction.log) and [paired tests](tests.log)
passed with the matching tools available. A spare [standalone build](stopped.log)
passed the default tests. Its duplicate RocksDB compilation was stopped
on a nearly full filesystem. The feature run above reused a populated
offline Cargo cache and checked the exact changed sources.

## Reproduction

The changed sources blocked the [old comparisons](blocked.log) at the
hash of `checked.rs`. The [private projection](../RE-009-i3910-process-lock/project.py)
now reverses the three recorded source hunks only on authenticated
postimages and checks the recovered preimages. The [replay](projection.log)
checks the new projection and all nine previous profiles. The earlier
patches in the two linked packets apply to that private checkout.

From the repository root on Linux with the pinned Rust 1.95.0 dependencies,
run the following. Supply the [same offline release target](../RE-009-i3910-alt39/README.md)
as the earlier layout experiment for the final command.

```sh
p=research/work-items/RE-009-i3910
a=src/node115-db/archive-block
sha256sum --check "$p-archive-admission/SOURCES.sha256"
cargo +1.95.0 test --locked --offline --manifest-path "$a/Cargo.toml"
cargo +1.95.0 test --locked --offline --manifest-path "$a/Cargo.toml" --features async-reader,archive-index
mkdir -p work
out=$(mktemp -d work/admission.XXXXXXXX)
python3 -B "$p-process-lock/project.py" archive-admission "$out/before"
(cd "$out/before" && python3 -B "$p-wire38/replay.py")
python3 -B "$p-wire40/replay.py"
python3 -B "$p-alt39/verify.py"
bash "$p-archive-admission/compare.sh" "$target" "$out/comparison"
```
