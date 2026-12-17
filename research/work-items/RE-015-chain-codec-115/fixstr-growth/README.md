# RE-015 #3909 • Chain fixstr reserve decisions

Global configuration (constants), Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7b1575460db65981f2b7b7b0c2d31c869e8ca31c`. Independent MIT Rust in
`src/node115-chain-name-codec`. The parent packet stubbed growth. The base
Rust tests used a fixed prefix and skipped the trace column. This change
predicts the requested capacity at each write and checks actual Vec output
and final capacity from each original starting state.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7 and
rustc 1.95.0, run the following. The shell script includes flags, lockfile
hash, two optimized probe builds and checks for equal executable hashes.
Only independently built code runs. The target is static input.

```sh
d=research/work-items/RE-015-chain-codec-115/fixstr-growth
bash "$d/check.sh" > work/replay-growth.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Linked ELF VAs. Each row gives writer, grow and layout helper FDE starts.
Their lengths are 689, 142 and 233 bytes respectively. See offline.log
for FDE addresses, hashes, every writer call and full helper disassembly.
Writer branches and bytes are in the parent's instructions.tsv.

| Writer | Eight direct sites reach | Grow +0x5f reaches |
|---|---|---|
| 0x2674b80 | 0x231e050 | 0x231dc90 |
| 0x467f2d0 | 0x43bd910 | 0x43bd550 |
| 0x57c1de0 | 0x5963a10 | 0x5963650 |

Observed growth arguments are vector, used, additional, 1, 1. At grow
+0x17 the addition branches on carry. The unsigned comparisons select
the greater of required and twice capacity, with minimum 8 for size 1.
The layout helper multiplies by element size and checks overflow and
an unsigned limit of 2^63 minus alignment. Thus even a representable
required size can fail on doubling. On valid byte layouts zero capacity
takes the allocation call at +0xb1, existing capacity the reallocation
call at +0x7b. These role names are inferred. RELATIVE slots 0x64df480
and 0x64df588 point to 0x6355830 and 0x635a7a0. Null yields failure
status 1. Grow writes pointer and capacity only on success. Failure
transfers through 0x64df498 (addend 0x141e264).

## Implementation and comparison

The parent Python interpreter supplies actual writer control flow.
The callback specializes the disassembled arithmetic by hand, assumes
successful allocation and retains a synthetic pointer. It does not
interpret the helper instructions. The Rust probe compares both sites
against those requests. For each copy 30/120 cases need no growth,
87 need one and 3 need both. Length and capacity 1 with a seven-byte
name produces 8 then 16. All 360 agree. Substituting minimum 4 changes
13 requests per copy, skipping doubling changes 57. Rust tests also
cover invalid metadata and both sides of the layout threshold.

## Results and limitations

No masks, new body comparisons, registrations or gate requested. These
are already registered serializer and dependency extents. None on
invalid metadata is a Rust domain guard. Allocation internals, actual
failure effects, unwinding and full configuration identity remain open.
Next trace the rejected-name visitor arguments and output writes.
