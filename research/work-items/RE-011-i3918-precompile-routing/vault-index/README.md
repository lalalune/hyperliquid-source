# RE-011 #3918 • Vault deque index at 0x4553090

Component evm, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ac61981af8d81142aa61e88abfe0197696e6d631 delegates lookup.
The registry already tracks node115-upper-twin-4553090 as action-dispatch
with a sibling body. This independent MIT Rust comparison provides source
and a direct EVM caller for that range. No additional coverage or gate.

## Reproduce

Run from root with cached locked dependencies and versions in offline.log.

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-index
bash "$q/replay.sh" >work/vault-index.log && diff -u "$q/offline.log" work/vault-index.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_index.rs exported by address_reads.rs reproduces one complete FDE.
Test results: src/evm/tests/vault_index.rs checks 16875 positions per profile against ordered odd keys, including misses, empty and split storage.
Runtime logs: offline.log contains static analysis and independent Rust tests only.

The vault-output trace shows 0x38e0b6b calling this FDE with the second
address, testing AL bit zero and checking RDX against length. ELF text
file offset is VA minus 4096. The helper reads length at +24, capacity
at +0, head at +16 and storage at +8. At 0x45530d2 the first wrapped
key partitions the search. Equality returns the first segment length.
The two loops compare 20 bytes per 208-byte stride, adding the segment
offset at 0x4553258 on the second path. Misses include an insertion
position. VecDeque and Result are inferred from these observations and
the exact compiler result. Sorted unique keys are the test domain.

## Implementation and comparison

compare.py runs two standalone rustc -O object builds. No linker or LTO.
The 477-byte text sections agree. Raw equality is 457/477 against
[0x4553090,0x455326d). The only differences are five GOTPCREL fields
at decimal offsets 68, 227, 272, 384 and 430. Applying S-4-P for
the observed memcmp slot 0x64dfb50 gives 477/477 without masking.
The comparison rejects changes at each field and the first and last byte.

## Results and limitations

The dynamic libc implementation, linked crate placement, whole ELF and
global ownership are unresolved. No captured execution. Next connect
the deque and tree payloads to the 0x0802 adapter.
