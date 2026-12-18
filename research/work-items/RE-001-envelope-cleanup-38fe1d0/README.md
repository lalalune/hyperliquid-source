# RE-001 #3906 | The 352-byte row destructor at 0x38fe1d0

Foundation allocation, rust-core dependency. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base f6d105cc83. The [owner inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identified a std location. This comparison identifies a compatible
transaction payload using the [archive ownership](../RE-009-node115-archive-value-ownership)
lockfile and the envelope type of [checked.rs](../../../src/node115-db/archive-block/checked.rs).
No first-party or gate change.

## Evidence

[census.json](census.json) retains the original ELF bytes of the whole
[0x38fe1d0,0x38fe5f0) FDE and three caller slices. At 0x389fd68,
0x38afdbf and 0x38b22a9, multiplication by 0x160 computes the allocation
size. The same caller FDEs drop a local on unwind at 0x389fda5, 0x38afdee
and 0x38b22d7 respectively. The selector is a qword at +16. Values 0..3
index signed offsets at 0x79eb38, reaching function offsets 41, 412, 83
and 237. The unsigned above-three branch reaches +557.

The first case has no access-list release. The others walk 48-byte rows,
freeing 32 bytes per inner element before releasing the list. The fourth
case releases another 32-byte-stride allocation, and the default arm uses
136 bytes per element. Each arm invokes a payload drop via slot +32 at
0x38fe209, 0x38fe2a3, 0x38fe352, 0x38fe3e3 or 0x38fe499. The first
argument is a field address. A later Once check admits states 0, 2 and
3 and panics for other states via the text at 0x7a1742 and Location at
0x646edc0. The object matches all 60 text bytes and the compiler's full
futex.rs path, line 91 column 18.

These observations fit the five EthereumTxEnvelope variants with
TxEip4844 and a cached hash. The 16-byte prefix is represented by u128.
Its meaning, concrete type and grouping are unresolved. The destructor
alone cannot establish the provenance of an archive row.

## Implementation and comparison

[tx.rs](tx.rs) checks the size and payload offset at compile time.
The locked Alloy 2.1.1 build uses bytes 1.11.1. This supplies the compatible
by-address ABI described by the archive packet. The first exploratory direct
object against the current archive block with bytes 1.12.2 loaded the field
value. Neither experiment uniquely identifies the original crate revision.
One codegen unit with the compatible lock still yields a 1,052-byte body.
Four units plus ThinLTO with the allocator in the driver produce the
1,056-byte function on both clean builds.

One complete STT_FUNC and one FDE. Zero raw-equal bodies, one qualified,
916/1056 bytes equal raw and 916/916 outside 35 four-byte object relocations.
Checks cover symbol/type/addend, switch contents, data addresses, resolved
allocator and panic slots and the unwind PLT import. FDE instructions agree
excluding CIE delta, initial PC and LSDA address. The LSDA agrees byte for byte.
The verifier rejects a bit flip at every position including displacements,
a one-byte shift, truncation and extension. [offline.log](offline.log)
includes the negative extent and input hashes. No additional helper or
copy counted. Concrete payload vtables, allocator implementation, personality,
caller builds and whole-image linkage remain open. Next trace which Bytes
vtables can reach the five indirect calls.

## Reproduce

From the repository root, Linux x86-64. Static only. The existing locked
dependencies must be cached. The last link is suppressed. No target runs.

```bash
p=research/work-items/RE-001-envelope-cleanup-38fe1d0
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-009-node115-archive-value-ownership/Cargo.toml
bash "$p/build.sh" i22t1
bash "$p/build.sh" i22t2
bash "$p/build.sh" i22t3 1
python3 -B "$p/census.py" work/i22t1 work/i22t2 --control work/i22t3
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial generation add `--write` to the Python command, then run
`python3 -B "$p/register.py"` and `make catalogue`. Registration uses
register_census_delta and puts only this entry in dep-rust-core-02.
