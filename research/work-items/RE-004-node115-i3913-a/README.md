# RE-004 #3913 · Referrer lookup during registration

Does the entry hook in the [registration replay](../RE-004-i3913-register-referrer-emulation/)
select the same records and insertion positions as the actual lookup, including
at representation changes? Linux x86-64 #115 only, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Main 2014a59d0c9c9b36d5c2e21766adff8f8faa6645. Packet-only behavior work.

The supplied [lalalune issue](https://github.com/lalalune/hyperliquid-source/issues/3913)
remains relevant for full acceptance. Its missing registration vectors already
exist. Main also has fee_tiers in hl-node trades and the quote residual and
volume window packets. The specific follow-up here is the registration packet's
explicit exclusion of the referrer entry body. RE-008-node115-l1map-entry-layouts
compares that function's shape and RE-004-fees-referrer-bulk studies collection.
This adds interpreted lookup behavior and its caller effects. No new byte window.

## Offline reproduction from the repository root

    bash research/work-items/RE-004-node115-i3913-a/replay.sh

Python 3.12.3, rustc +1.95.0 (59807616e), GNU objdump 2.42 for inspection.
The script builds the independent Rust model and compares against fresh
interpretation, then checks the log and manifest. Keep Python assertions enabled.
No node execution. Dependencies at this revision include tools/x86_115.py
(f646596998e8bab825bc2c74037ff4e106696b8001999755cd9f341ed466dd92)
and the linked packet's verify.py
(24b8cadfb3ce3b96714a891ea8d1206d447044fcbdc70aef91745c2ee43820c7).

    make doctor
    make verify
    objdump -d -Mintel --start-address=0x3c193d0 --stop-address=0x3c1a24b artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x3ccb770 --stop-address=0x3ccbba4 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x4556550 --stop-address=0x4556717 artifacts/node/115/hl-node

Doctor reported no captured execution. Verification timed out. A bounded
retry (timeout 12 make verify) passed artifacts and imports and timed out
in verify_packets.py. Full repository verification remains centralized.

## Observations and inference

The replay authenticates the ELF, checks unwind extents against .eh_frame
and decodes calls at 0x3c1941c and 0x3c19665 in 0x3c193d0..0x3c1a24b.
Both reach 0x3ccb770..0x3ccbba4. The ring path calls 0x4556550..0x4556717.
Both bodies run in the interpreter. Labels for maps and operations are inferred.
The seed catalogue has no address seeds. FDEs alone establish no ownership.

* With first word 1<<63 and count below 32, control reaches 0x3dacee0
  before lookup. At 32 it searches the tree. Node count is u16 at +0x456,
  keys start at +0x378, child pointers at +0x458. An internal hit retains
  height 1. A miss returns the leaf and insertion slot. The caller at
  0x3c19448 uses node + 80 times slot for an occupied record.
* Wrapped 104-byte rows return a logical index. A miss at 63 still returns
  that index. At 64 a miss reaches 0x387feb0, while a hit stays in the ring.
  Compact and promote denote calls only. Neither collector is executed.
* The Rust model consumes physical keys and head or ordered nodes, without
  target answers. The log samples query suffixes and hashes all 693 result
  lines. Odd keys share 19 bytes. Every hit and intervening gap including
  both ends is queried. Three single-byte changes in interpreter memory
  shift each threshold or shorten memcmp and change the observed outcome.
* Parent lines give layout, length, query suffix, mode, returned u16 and
  resulting code. Both calls run across the suite. Existing users get 0xa8
  in mode 0 and keep their code. Mode 1 replaces it. Absent users receive
  NEW in both modes for these inputs. All 20 runs compare status, records
  including opaque history, code mappings and code representation with the
  earlier hooked replay. The direct lookup comparisons are independent of
  that hook. Initial testing found that mode 1 on a miss also reaches tree
  insertion, so the replay checks the forwarded vacant fields in both modes.

## Limits

The parent retains the prior ledger, code-entry, insert, allocation and
library hooks including memcmp. Synthetic trees have one internal level.
Only fields consumed by these paths are modeled. No conversion completion,
physical insertion, allocation failure, unwind, deep tree, integrated node
or equivalence claim. No crate, registry or gate change.
