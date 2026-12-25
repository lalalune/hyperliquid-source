# RE-002 #3929 · Reserve extension lengths and byteorder on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `3ec973d625a1aced38545d4d46000651ed099323`. Local23-byteorder,
vendored-crates. This packet adds a source replay and static caller proof only.
No registry or gate changes.

## New caller boundary

Three unregistered 6,824-byte FDEs each distinguish an extension in the
Reserve value position from one in the field identifier position. These
roles follow from separate visitor vtables, independently of the length
helper. Addresses below are ELF VAs.

| Caller | Inline visitor | Field length call → ext_len | Field visitor |
|---|---|---|---|
| 0x1c3f8c0 | 0x2b8a5f0 | 0x1c3ff16 → 0x1c53790 | 0x2b8a670 |
| 0x326d210 | 0x35f0390 | 0x326d866 → 0x34a3440 | 0x35ec1d0 |
| 0x4b7c150 | 0x59f2c30 | 0x4b7c7a6 → 0x4c296c0 | 0x59f2ae0 |

The earlier [Reserve sequence](../RE-001-node115-foundation-reserve-sequence/)
and [LegMap pair](../RE-001-node115-foundation-leg-map-pair/) work identifies
the middle caller. [Shared rmp references](../RE-002-node115-rmp-shared-link/)
already links all six registered ext_len copies. This replay examines the
three reached here. It checks actual PC-relative FDE headers at the index
locations, complete body hashes, instruction boundaries and selected CFG
edges. The seed catalogue supplies no inferred addresses.

* In each caller, both relative tables loaded at +0x87 and +0x5b3 select
  exactly c7–c9 and d4–d8 for the two extension arms. The first leads to
  +0xb2 and a second switch at +0xc5. Ext16 at +0xe55 checks two bytes,
  rotates AX by eight and advances the slice by two. Ext32 at +0xe96
  checks four, branches to +0xfc8 and swaps EAX. Both short paths drain
  the remaining slice at +0xea8, set tag 1 and use the same EOF descriptor
  as the out-of-line helper. Success reaches the depth check at +0xfdc.
* The field arm at +0x647 calls ext_len at +0x656. Tag 9 permits the
  depth check, with the length taken from result +4. Both paths put the
  length at rsp+0x28 and initialize the next byte at rsp+0x2c to zero.
  Calls at +0x1033 and +0x6ac reach separate registered Serde
  visit_newtype_struct bodies. Following their RIP-relative vtables via
  R_X86_64_RELATIVE at slot +24 reaches formatters for `struct Reserve`
  and `field identifier` respectively. This identifies the two expectations.
  It does not imply the visitors accept extension values.

## What the source binds

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) give
an unversioned rmp-serde path. The ELF contains one literal
`rmp-serde/src/decode.rs` and zero `byteorder` substrings. The local
rmp-serde 1.3.0 (MIT) decode.rs lines 387–411 and 614–621 use
ReadBytesExt with BigEndian through ReadRefReader::read_exact.
The two byteorder trees (Unlicense OR MIT) have identical io.rs and
different lib.rs, including pack_size and pack_size128 changes outside
these fixed-width reads. Their manifest default enables std. The
1.4.3 requirement of rmp-serde and the 1.4.2 requirement of rmp 0.8.14
are version constraints. The runtime graph resolves byteorder 1.5.0
with rmp 0.8.15 and serde 1.0.229. Archive-block resolves 1.5.1 with
rmp 0.8.14 and serde 1.0.228. Local hashes are in offline.log.
No upstream archive identity or private fork is established.

Both builds produce the same 263 bytes and 18 switch destinations.
Each comparison gives 255/263 raw equal, with differences only at
16–19 and 170–173. No bytes are patched. The two PC32 references
resolve to the compiler switch vector (each offset relative to table
base) and a descriptor with length 27, tag 37 and the literal
`failed to fill whole buffer`. Its object pointer is R_X86_64_64 and
its linked pointer is RELATIVE. The verifier follows the actual
references and checks their content, without predicting unique placement.
No external helper call remains in ext_len. The no-std control fails
to import ReadBytesExt in both graphs. This establishes the feature
requirement for these local callers. The node bytes cannot distinguish
these versions or establish the original dependency graph, feature set,
or build flags. The three caller addresses are reconstruction leads.
No new full source window, unwind equivalence or coverage credit is claimed.

## Offline replay

From repository root with the indexed target, rustc +1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.32, run

```sh
P=research/work-items/RE-002-node115-local23-byteorder-proof
python3 "$P/verify.py" >work/local23-byteorder.log &&
cmp "$P/offline.log" work/local23-byteorder.log &&
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Preflight make doctor passed. The first make verify timed out in packet
verification. The retry passed (17,404 manifests). Both initial
`cargo +1.95.0 build --offline --locked --release -j2 -p rmp-serde`
attempts with the respective original manifests rejected stale locks.
The verifier copies the manifests and locks under work/, expands local
paths and allows only shlex 1.3.0 lock additions. It builds the same
package offline with two jobs, then uses those rlibs with rustc -O,
one codegen unit and LLVM inline threshold 100. Two function references
appended to a temporary source copy keep the private specialization
visible. Default inlining folded it into the wrappers, and taking its
address directly produced a different 267-byte ABI witness. Neither is
used as a match. A separate panic-abort source executable tests eight
lengths, cursor positions and all seven truncated prefixes per graph.
Redirecting the Ext16 entry to the float32 destination in each copied
field table removes exactly that marker from the expected set.
Only licensed local source and the test harness execute. Node analysis
is entirely static.
