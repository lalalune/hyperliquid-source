# RE-001 #11358 · Which object reaches the referrer CLI drop?

Node runtime / foundation. Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and comparison base c873ea2f77d9d58fd016cf41a112a91399bdf865.

## Evidence

Change types: non-ui

Proof of change: RE-012-i11361-referrer-states-file already notes a
discarded error. RE-009-node115-snapshot-write-error ends at the
formatter and local cleanup. This connects that particular failure to
the indirectly called specialization in RE-001-node115-foundation-time-errors
and RE-001-node115-foundation-record-writer. The six-entry table is
shared across contexts. Using a static string here would select the
wrong allocation and dispatch.

* On the no-height CLI route in sibling i11358-referrer-cli, follow
  0x273bc6d through the staged writer call at 0x26a4c5e (see sibling
  i11358-referrer-writer). Condition on nonzero RAX from 0x5ca5110
  at 0x150255d. The branch falls through to 0x1502575. At 0x1502729
  RSI is stack aligned (entry RSP = 8 mod 16, push, subtract 64,
  add 16). The formatter tests bit zero of that address. Thus the
  0x14cbe40 immediate-string tail is excluded here.
* 0x14cbdd0 hands the formatted record and a 48-byte temporary to
  0x14cc590. On allocation success the vector stores reproduce
  table 0x63fa198, bytes 8..56 from RSI and 56..80 from RDI. This
  includes the mixed vector at +48. The constructor returns the base.
* RBX preserves that pointer across 0x150c590 and each optional
  0x635de30 release. 0x273bc81 reads word zero, passes the base in
  RDI and dispatches through RELATIVE entry zero to 0x14cb790.
  This tests dword +8 for 2 before dropping +16 via 0x1553950,
  conditionally releases +64 using capacity +56 and tail releases
  the 80-byte allocation. On normal return the caller joins the
  null result at 0x273bc89 to dispose of the rows.

## Reproduce

Test results: From repository root with Python 3.12.3, assertions on,
Capstone 5.0.7 Intel and sibling storage reader. Linked ELF VAs,
exclusive ends, .text file offset VA minus 4096. No captured execution.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-error-return
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt includes actual FDE headers and body hashes,
selected instructions, four of four optional release combinations
(bit zero temporary path, bit one serialized bytes) and seven rejected
in-memory mutations including a valid adjacent method. Branch combinations
are static preservation checks, with no claim all are reachable.

## Implementation and comparison

No new Rust build, masks, registry bytes or gate. Controller can attach
0x273bc87 to node115-foundation-anyhow-14cb790 for this failure only.
The current src/hl-node/src/engine/referrer_states.rs save_referrer_states
returns write errors through the question mark in src/hl-node/src/main.rs
and the CLI selects status 4. The target consumes this result locally.
This does not establish process exit status or authorize swallowing
input or serialization failures. Assumes SysV normal returns and valid
records. No filesystem effects, full formatter, allocator or exception
semantics tested. Next check landing pads for a throwing drop.
