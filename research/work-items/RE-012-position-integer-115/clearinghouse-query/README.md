# RE-012 #3921 clearinghouseState through the selected position response

Info API, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base af8990741137ab75acb6e72697b73526a3c6043c. Independent MIT Rust
src/node115-position-integer/clearinghouse_query.rs now accepts the
existing node115-info-request-value InfoRequest and binds the owner,
user and indirect state. Previously callers had to resolve these inputs
and select a response mode themselves.

## Reproduce on Linux x86-64 from repository root

    p=research/work-items/RE-012-position-integer-115/clearinghouse-query
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/clearinghouse_query.rs "$p/driver.rs"

Temporary direct rustc builds per ../group-writeback/check.py (edition
2021 for probes including the request enum, 2024 for l1_map). No Cargo
graph edits. Synthetic Rust execution only. offline.log captures versions,
source and fixture hashes, GNU disassembly of both entire frames, readelf
records, direct calls and mutation deltas. Deliberate mutations can warn.

## Target evidence

ELF VAs, text offsets subtract 4096. From the clearinghouseState route
in RE-001-node115-integration-20261217/info-query-links, both calls
in 0x2a46df0..0x2a47701 reach 0x297bb50. Unsigned byte length at
request+16 must be below 101. At or above that boundary the result
has outer word 1, tag 0x158 at +16 and length at +40. Otherwise the
20-byte user at +24 is saved. State+0x1330, name pointer and length
reach 0x446af70 via 0x64e6a68. As previously mapped in RE-007
node115-dex-registry-logic-byte-matches, an empty name takes row zero
or the nonreturning path at 0x446b04d. Named lookup steps by 0x510.
The overflow branch after zero minus [+0x378] skips the signed minimum.
Other rows compare length and bytes via [+0x4a0] and bcmp, first equal
wins. Exhaustion returns 0x156. The caller propagates the error with
outer word 1. Only 0x1a2 uses the returned pointer at +8.

0x297bbd4 moves that pointer into RDX, replaces the slot with the
original state and writes zero at descriptor offset zero. RCX points
to this descriptor. RSI receives the saved user and R8 is zero. Normal
return writes outer word zero with response at +8. The descriptor byte
at 0x2b92090 selects state+96 and grouped collection as detailed in
../account-batch. See ../initial-account for the two independent reads.

## Validation and limits

The prior grouped oracle supplies 540 inputs with both account outcomes.
Eleven probes per input exercise exact and prefix names, case, duplicate
precedence, empty selection, literal spot, empty registry with either
name form, a different user, a separate request arm and UTF-8 byte
boundaries. Each compares error or response fields and read trace.
The replay checks the prior static and snapshot transcript prefix.
No wire decoding, native error storage or drop equivalence, allocator,
locking, constructor arithmetic, binary placement or full gate claimed.
Per-house tables and helper returns are resolved inputs. No new window
registration or normalization. Next trace how both 0x2a46df0 return
paths move successful and failed payloads into the outer response.
