# RE-009 #3910 storage 02 — shard selection to checkpoint argument

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The seed catalogue has no inferred addresses. The index rows 5567 and 5632
agree with the pcrel FDE fields independently read in verify.py. See offline.log
for body hashes, bounds, branch destinations and the direct call xref.
At 1692cae ECX is saved in R13D. At 1692d0f the hub word at +24 is tested
before reading +32. The scan zero extends R13B and a u16 count. With RDX
initially -1, the +101 load starts at +100. The signed comparison of
zero-extended bytes continues for result +1. Exhaustion uses count as
index. Height borrow and absent root branch to 1692f6c. Otherwise a miss
loads +112+8*i and loops. Equality loads +8+8*i, adjusts RBP by 16 and
passes it via RDI at 1692dfc to 1698c00 at 1692e02.

## Reconstruction and limits

The dependency-free no_std crate's lib.rs and adversarial tests model abstract
values and optional children. Its 256-key logical fixture cannot represent a
single native node under these offsets. image.rs adds a safe address projection
for contiguous synthetic node images. Twelve value slots would intersect the
count, so it rejects more than eleven. This is a non-overlap assumption,
not proof of allocator capacity. Sorting checks, visit budget, checked arithmetic
and invalid-link errors are local safeguards. None represents the miss arm,
not a recovered native return. No full image validation, object dereference,
formatting, unwinding, checkpoint execution or persistent schema is claimed.

## Evidence

From the repository root run the following commands.

```sh
p=research/work-items/RE-009-node115-part-storage-02-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cd src/node115-db-hub-byte-key
cargo +1.95.0 fmt --all --check
cargo +1.95.0 clippy -j2 --locked --offline --all-targets -- -D warnings
cargo +1.95.0 test -j2 --locked --offline
cargo +1.95.0 test -j2 --locked --offline --release
```

Python with pyelftools and Capstone decodes the authenticated target. A
hand-interpreted linear scan using decoded field operands checks the release
Rust partition search over 256 high-bit-tagged queries per configuration,
including all twelve child slots. The in-memory displacement mutation bypasses
the digest check deliberately after authentication. It changes all 46 hit
results. No target code runs. Existing wave2 catalogue records already report
692/841 and 220/264 raw equal bytes respectively. No masks, new compiler
identity, registry additions or gate changes are proposed.

Test base 2fb4473e1abffd86473887c9de4c109c40f8ffc5
