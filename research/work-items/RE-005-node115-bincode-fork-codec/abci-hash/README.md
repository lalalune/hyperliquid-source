# RE-005 | ABCI GreetingHash metering and wire inverse

Serialization, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 6827ab5d56ffb0b041a496c4826577214e572ddf after synchronization.
Change types: non-ui

## Evidence

Proof of change: before.log records the missing fork module on 0a23f34dd.
The existing net-utils implementation already handles complete values.
The two corruption probes in check.log expose different partial-read behavior.
The new src/bincode-fork/src/abci.rs reuses BlockSignature and bulk Record.
No transport code changed.

Runtime logs: check.log from the repository root via

    bash research/work-items/RE-005-node115-bincode-fork-codec/abci-hash/check.sh

Static ELF VAs, FDE-bounded filtered objdump with raw bytes. 2ceaf98 calls
2ce1dc0. The u32 selector references GreetingHash and 0..2 at 60f7b7
and 456bb0. Two 232cfe0 calls with 2e3c0f0 reserve 72 per row, refund
before decoding and invoke 2cd7d90 twice per signature. Each group reserves
32 then releases eight per word. After one count and an invalid first
limb this leaves 4+32+8+32=76 charged, versus 52 in net-utils.
27392f0 routes the two map vectors through 232c5f0 and 2dd25f0 to
232be90. The 96-byte rows use 24e80f0 and 2455370, each reading a
20-byte key then 2cd7830 with the same two limb groups. 2941350 reads
the final hash. Three separate calls to 2cd9710 each read two 2cd7bb0
fields (diagnostic 5 at 2cd7c68/80 versus U64 in net-utils) then charge
2048 before copying. See RE-017-node115-greeting-encoder-source for the
2cd6de0 writer and independent schema.tsv generator.

## Results and limits

Test results: 89 passed per locked offline profile. All 18 nested fixtures
agree with both Rust writers and readers. All 16574 short inputs and as
many short destinations fail. Tests include invalid selectors, count
overflow, both vector positions and short fixed copies. The probe shares
scalar primitives. No target execution, map normalization, allocation
identity, full indirect closure, compiled match, masks, registration or
gate claim. Next compose the outer selector, blob and three scalar branch.
