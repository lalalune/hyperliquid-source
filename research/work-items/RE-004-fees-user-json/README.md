# RE-004 #3913 · JSON pair and fee UserState under 0x4704a00

Fees. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ea08a1903171829b6915179c1412e7798c29d2c8. Static ELF
virtual addresses and exclusive ends. Two dependency specializations.

## Observations

[User insertion](../RE-004-fees-user-insertion/) leaves the call at
0x4704aab unresolved. Its destination 0x3f79910 reads one pair, calling
0x3fd1e90 at 0x3f79a60 and 0x4087d80 at 0x3f79b8d. These are the only
indexed direct callers of the two measured functions. The second body
calls the [optional fee state](../RE-004-fees-optional-state/) reader
0x4515be0 at 0x408835b and 0x40886f9. Its duplicate-key errors use
m, F, T, l, r at 0x7c1a51, 0x7c2825, 0x7c26e5, 0x7c1b69 and 0x7c1d84.

The two Expected tables at 0x647c370 and 0x6480e80 bind via +24 to
0x38db600 and 0x3c4d170. Both formatter bodies place against their
literals at 0x7a0390 ("a tuple of size 2") and 0x456830 ("struct
UserState"). The Display adapter at 0x46dd7f0 references 0x64df720.
The 90 signed entries at 0x7c0b20 use bases +0 and +180. Each compiled
PC32 entry resolves to a decoded instruction in 0x4087d80.

## Implementation and comparison

The [collection model](../RE-004-fees-user-collection/) infers a User
key and a record holding two maps, optional date, optional user and
optional fee state. It uses the explicit Serde expectation for UserState.
[Iterator context](../RE-004-fees-user-sequence/context.rs) supplies
address-taken tree methods. The additional reader in context.rs places
another std::io::Error cleanup in the JSON codegen unit. This explains
why the longer paths call 0x3f38b20 directly, including at 0x3f79c8d
and 0x40888d3. Event supplies compiler context only. Its presence in
the original node is unknown.

| FDE interval | FDE | Raw equal | PC32 | PLT32 | GOTPCREL | LSDA |
|---|---|---:|---:|---:|---:|---|
| 0x3f79910..0x3f79d60 | 0x12811b8 | 982/1104 | 6 | 16 | 10 | 64 at 0x3187e4 |
| 0x4087d80..0x40898e1 | 0x12887dc | 6635/7009 | 24 | 54 | 20 | 252 at 0x325178 |

Two builds agree on complete post-LTO STT_FUNC bodies. The model is
compiled from one fixed source path into separate output directories.
Distinct input paths changed two anonymous symbol suffixes in the
helper comparison. No suffix stripping is used. Both readers differ
raw and agree after applying S+A-P to all 130 four-byte RELA fields.
No other normalization. The target-derived bindings are checked against
repeated symbols, call destinations, GOT slots, dynamic relocations,
data and unwind records. Each reader has one matching same-size indexed
shape. Earlier 0x1de5450 and 0x1ef6e90 have different extents and bodies.
Without the extra I/O reader the candidates measure 1063 and 6965 bytes.

The same replay places 21 direct helpers with 6140/6567 raw bytes,
111 fields and 66 further jump entries. This includes the pair cleanup
at 0x3f244f0, user state drop at 0x3f3bf00 and the rbts field table
at 0x6476820 used by 0x4515be0. The latter two bodies have matching
shapes elsewhere. No helper or twin adds coverage.

Following the [vote reader comparison](../RE-005-i3912-vote-fee-json/),
the probe selects vendored serde_json 1.0.152 with memchr 2.8.2.
This brings the peek_error callee at 0x3ef1a90 from the 207 bytes
observed with 1.0.154 to the target 102 and places all seven fields.
The read.rs location now agrees at line 570. This choice is a build
hypothesis. The other libraries come from the collection packet.

### Byte-length diagnostics

The original model printed twice the byte count in ExpectedLen, with
a trailing " bytes" in HexBytes. The 67-byte format at 0x43e1d1 ends
at the argument. The inner formats at 0x431b69 and 0x430ab4 carry the
unit. build.sh changes only the generated diagnostic source, keeping
the wire checks and earlier packet intact. The exact-length case for
a User now prints "20 bytes". Copying the lower bound into the format
arguments gives the 156-byte Display body instead of a 140-byte candidate
that borrows the bound. At 0x647afe0 the +24 slot binds the 51-byte
Expected method at 0x3f14650. The replay checks both bodies, all nine
fields, three literals and the dynamic edge through 0x64e0920 to
0x2eabed0. See the [impl-serde bindings](../RE-002-node115-rust-impl-serde-hex-bindings/).
These two auxiliary body checks do not compare unwind data.

## Replay

Use Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0
on Linux x86-64 with the pair and collection lockfiles cached. Run
from the repository root. Only reconstructed tests execute.

```sh
set -eo pipefail
base=research/work-items/RE-004-fees-user
bash "$base-pair/build.sh"
bash "$base-collection/build.sh"
p=$base-json
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.log records the compiler, input hashes and ten tests including
all truncated prefixes of a nested JSON example, each repeated outer
field and a short pair. census.py --write emits unlinked bodies.bin and
census.json. The default replay checks both, including CIE, FDE,
personality and LSDA. offline.log records 64904 rejected bit changes,
130 moved bindings, four shifted extents and 65 data or dynamic changes.

## Remaining gaps

No first-party credit or gate change.
The map readers 0x3c85940 and 0x3c84b60 measure 2313 and 2520 vs 1729.
0x3906900 measures 958 vs 938 and 0x3905690 differs outside the
relocations. Source path lengths and prefixes differ.
Indirect calls, transitive cleanup, full data identity,
the component denominator and whole-image identity remain open.
Next compare the byte-string collection path from 0x30809c0.
