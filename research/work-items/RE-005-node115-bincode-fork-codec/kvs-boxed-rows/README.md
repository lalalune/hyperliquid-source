# RE-005 | EVM snapshot boxed row vectors

Serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 28e7e2c737386f6ace66d74c570ea4c04ca47b8a.

## Reproduce

    bash research/work-items/RE-005-node115-bincode-fork-codec/kvs-boxed-rows/check.sh

Run from repository root with offline Cargo. check.log preserves versions,
input hashes, complete selected ELF VA FDE disassemblies and test results.
Only reconstructed code runs. Scratch files go to work/serkvs.

## Evidence

Change types: non-ui

Proof of change: before.log excerpts the same locked dev kvs_rows test
on the base with the new tests applied. Box<[u8]> lacked Decode and
Box<T> encoding required sized T. The new slice implementation in
src/bincode-fork/src/de.rs and relaxed bound in enc.rs let the existing
tuple and Vec codecs process the four-word row directly.

At 232c15c the outer count uses 2cd7ac0. The checked shift by five
and 8000 hex cap at 232c181 and 232c1c7 match size 32 and a MiB
initial allocation bound. 232c256..270 refunds a row before calling
R14. See RE-012-node115-gossip-evm-pair for the 26ffa1b binding to
2cd7660. Both calls to 232bd60 there decode byte buffers, each with
the same 2cd7ac0 length reader. Its fast marker failures supply type 2
at 2cd7b78/90, the short path through 64e6c38 resolves to 58225c0
and supplies 3 at 58226cf/e7. Thus U32 versus U64 diagnostics depend
on remaining bytes. The two pointer/length results and shrinking
support boxed slices. In reverse, 2cd7fdc and 2cd803b call 2935e30
before their respective copies. Field names follow the snapshot caller.

Runtime logs: check.log and before.log. Test results: 96 tests passed
in each profile. Four new cases include literal length encodings through
65536, duplicate keys, checked count overflow, marker corruption at
three positions, and truncated value with and without enough budget.
No normalization, object identity, allocation failure equivalence,
new window or gate claimed. The existing standalone RE-012 pair and
pages comparisons remain distinct. Next connect the message selector
and compare the active ByteVec frontend on the same frames.
