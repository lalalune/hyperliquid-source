# RE-009 · Reth115 archive block payloads

Storage and snapshots, Linux x86-64 node #115, `artifacts/node/115/hl-node`.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

The question is which records the [archive reader](../RE-009-node115-archive-block-reader/README.md)
consumes after recognizing Reth115. The independent Rust implementation
[wire.rs](../../../src/node115-db/archive-block/wire.rs) supplies concrete
types to the earlier envelope. The [probe](probe.rs) passes ArchiveRow::decode
through the synthetic EvmBlocks table. No captured software ran.

## Observations

[verify_payloads.py](verify_payloads.py) checks the following virtual addresses,
direct calls, field literals, width tests and variant dispatches on the
digest-pinned ELF. [records.json](records.json) lists all 93 complete
decoded FDEs and their hashes. The scan follows selected operands.

* 0x2698618 calls 0x1968f20. The block arm reaches 0x17b82e0 then
  0x18eabc0. Its two sequence calls are 0x18eb613 for the sealed header
  and 0x18ebab6 for the body. The nested header reads the 32-byte hash
  at 0x1bf345e before the 23-element Header at 0x1bf367a.
* 0x1b356f0 reads transactions, ommers and withdrawals. At 0x1b366c3,
  length two takes the missing-element path. The third slot permits nil.
  The ommer loop calls the same Header decoder at 0x2685e13. Withdrawal
  elements at 0x267e133 reach 0x1be6a00. The signed transaction loop
  enters 0x1a2de80. Its first element calls 0x298edb0 for the signature.
  0x1c4c267, 0x1c4c2c2 and 0x1c4c4ae lead to two 32-byte reads and an
  eight-byte parity read. Its second element calls 0x17b6e60.
* 0x1c49f40 reads the receipt tag, boolean, cumulative gas and log vector
  in that order. The binary log path at 0x267bf4d reaches 0x1ba88a0.
  0x1be2370 reads an unsigned transaction payload, optional receipt and
  optional sender. Here unsigned means the wire value has no signature
  member. A one-element sequence fails at 0x1be34b7. With two elements
  0x1be38ba bypasses the sender reader. An explicit sender reaches the
  same address parser as the outer highest precompile address.
* The precompile field takes fixmap and fixarray branches to 0x2799980
  and 0x27fb8e0. The latter consumes pairs via 0x19505d0. Both read a
  20-byte address and call 0x1bca080. The inner map and pair sequence
  use 0x27b4150 and 0x27dbb20. All four refer to `duplicate key` and
  call 0x18bdb30. The key reads input bytes followed by gas limit.
  The result table at 0x5f2a08 selects Ok, OutOfGas, Error or
  UnexpectedError. Ok reads gas used followed by bytes. Gas values
  here and in receipts share slot 0x64e2580 → 0x348e980.

### Transaction dispatch

0x17b6f34 reaches 0x22dbf20. The identifier reader at 0x1a3a840 and
the receipt identifier reader at 0x1b67dd0 share 0x22dc0f0 and
0x22dc290. The five signed offsets at 0x5e9648 select these arms.

| Tag | Name | Dispatch | Payload decoder | Positions |
| --- | --- | --- | --- | --- |
| 0 | Legacy | 0x22dbf62 | 0x19db850 | 7 |
| 1 | Eip2930 | 0x22dc079 | 0x1939560 | 8 |
| 2 | Eip1559 | 0x22dc016 | 0x1b80670 | 9 |
| 3 | Eip4844 | 0x22dc046 | 0x1b11530 | 11 |
| 4 | Eip7702 | 0x22dbfdc | 0x1bf4160 | 10 |

The [field layouts](../../../src/node115-db/archive-block/transaction.rs)
are inferred from sequence calls and field tags. 0x22e2140, 0x22e2200
and 0x2a00100 lead to binary readers with length comparisons of 8, 16
and 32. In particular Legacy calls 0x22e2200 at 0x19dc387 before the
gas limit. It uses a 128-bit gas price. Eip1559 reads a gas limit then
two 128-bit fees. 0x26e5d30 handles creation or a recipient for the
first three variants. Eip4844 and Eip7702 call 0x1b772a0 directly.
The shared access-list call at 0x18bbb48 precedes blob hashes and a
blob fee for Eip4844 or an authorization list for Eip7702.

## Implementation and comparison

The lockfiles select published Alloy consensus and EIPs 2.1.1,
primitives 1.7.3 and serde 2.6.1. These are build inputs. Exact
upstream version and fork identity are open. The field visitors
compare live named Rust FUNCs in saved ThinLTO objects against whole
target FDEs. [Rebuilt bytes](rebuilt.hex) and target hex, relocation
offsets, signed addends and destinations are retained. Three bodies
match raw. For the other thirteen only four-byte PC32 operands are
masked. All 222 jump entries, including three interior table bases in
the Header byte visitor, resolve to the same instruction offsets.
All 16 referenced constant vectors agree over 16 bytes each.

| Attribution | Bodies | Raw equal bytes | Qualified bytes |
| --- | ---: | ---: | ---: |
| First-party wire field identifiers | 13 | 6,318 | 6,401 |
| Published Header and Withdrawal identifiers | 3 | 3,987 | 4,027 |

Separate cross-checks retain the 419 versus 403 byte transaction tag
mismatch and three already registered enum methods. None adds credit.
Their calls and data remain outside the 16-body comparison. No enclosing
deserializer, reader, trusted hash, state transition or snapshot equivalence
follows. The map uses local sorted storage. Internal allocation, iteration
order and error strings remain unverified. Other remaining questions include
the exact dynamic prefix passed by the reader and behavior on historical
archives. No gate change is requested.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc and cargo 1.95.0, ThinLTO, overflow checks,
saved objects, GNU nm 2.47 and Capstone 5.0.7. Two Cargo target directories
reproduced the same records. Run from the repository root with the locked
dependencies cached.

```sh
set -e
p=research/work-items/RE-009-node115-archive-block-payloads
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

check.sh compares the regenerated records.json with legacy symbol hashes
(`17h<16 hex>E`) and `.llvm.<N>` suffixes normalized. The probe's first-party
crates are path dependencies outside this packet's workspace, so Cargo derives
those hashes from the absolute checkout path and they differ between clones.
Every other field and rebuilt.hex must match exactly; `--write` leaves the
files unchanged when only those hashes differ.

Proof of change: Eight [payload tests](../../../src/node115-db/archive-block/tests/payload.rs)
and four envelope tests passed in debug and release. The hand-built
1,109-byte value passes point and forward/reverse range reads, with a
corrupt tag at height 256 skipped between 255 and 257. Controls include
every shorter prefix, parity 2, 19- and 21-byte addresses, a 17-byte
legacy price, gas field aliases, missing and duplicate fields, all
five transaction layouts and duplicates across map and sequence
representations. The verifier rejects 211 call, branch, literal and
variant mutations, 238 linked data changes and 16 entry corruptions.

Runtime logs: [Offline tests and comparisons](validation.txt).

### Subsequent validation

[Archive admission](../RE-009-node115-archive-admission/README.md) adds the
post-decode block checks and traces both precompile maps to the sorted
ring and tree builders. This fixture still exercises wire decoding alone.
The compiler symbols changed after adding those types. The comparison
bytes, relocations and target operands reproduced unchanged.
