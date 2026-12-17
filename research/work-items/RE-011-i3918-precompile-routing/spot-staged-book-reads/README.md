# RE-011 #3918 reachable order book fields in 0x0808

Component evm. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 5d258b07b745d53b0c5351d7c429443519cb6b37.
Independent Rust implementation in src/evm/src/precompiles.rs.

## Reproduce

From the repository root at this packet commit with the logged versions,
locked offline EVM dependencies and Python Capstone for prior probes

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-staged-book-reads
bash "$q/replay.sh" >work/stages.log && diff -u "$q/offline.log" work/stages.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy the packet into the reference checkout and capture
stdout of bash "$q/check.sh". The debug peer assertion stops that run
before the exclusion controls. No captured execution.

## Evidence

Change types: non-ui
Test results: 38 tests, 2601 new comparisons, 512 member-order controls, 80000 selected-row and 15360 index comparisons in each of debug and release.
Proof of change: before.log shows 256 incorrect unavailable results. offline.log shows zero after deferring stored reads in SpotSnapshot::execute_context.
Runtime logs: offline.log contains the digest, source and lock hashes, ELF VA excerpts, full member helper, FDE bounds, indirect slots and test results. Initial catalogue-check reported shared README.md drift.

## Observations

The two 0x469f430 calls use 288-byte records. For the peer rings the
last necessary in-row load at 0x469f62a spans +0xe0 through +0xe7.
The levels themselves live outside this row. No +0x108 load occurs
in this helper. A member failure at 0x3c1175a bypasses slot 0x64e9600.
Inside that slot's callee, a stale pair reaches 0x3c05b35 before
0x3c05b86. Otherwise 0x46debca and 0x46dec21 load both stored qwords
at +0x108. The local path uses 0x3c11862 and 0x38d27eb for its own
stored value. These paths do not read the trailing sixteen bytes.

## Interpretation and limits

oracle.rs moves the books beyond the synthetic levels, then cuts the
second row at every byte boundary. The first three cases force a zero
complement, non-singleton or stale pair. Direct requests can return
local median 50 with 232 peer bytes. Encoded admission rejects the last
two malformed identities even without books. The successful fourth pair
needs 272 peer bytes and yields 27 as derived in ../spot-paired-price.
Exclusion cuts the local row independently at every boundary.

The public full-record decoder keeps its stricter input contract.
Context decoding still validates container consistency and requires
both side headers, even for tree paths. These access controls model
partial captures only. No native panic, compiled identity, relocation
mask, registration or gate claimed. Next trace empty tree iteration
through 0x37c5dd0 and determine the exact fields it consumes.
