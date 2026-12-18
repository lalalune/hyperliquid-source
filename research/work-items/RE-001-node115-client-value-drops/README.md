# RE-001 #3929 | Who drops the two client queues?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry reference `01977902f981362759d6b808a9be646dd01fbff2`.
The [parent packet](../RE-001-node115-client-arc-owners/) stopped at opaque
168- and 176-byte values. Independent Rust probes now reproduce the
destructors, their distinct twins, and both Tokio channel release paths.
The [member list](members.tsv) gives ELF VAs, exclusive FDE ends, role,
incoming evidence and counts. [Records](records.json) retain object and
target bytes, ordered fields, LSDA, unwind records, controls and xrefs.

## Evidence

* From node-runtime clients, 0x64e7238 leads to 0x5a8c320. Its tree path
  reaches 0x51c3c40 through 0x524c6b0 and guard 0x51bb160. Its deque path
  reaches 0x57e35b0 through 0x585fa30 and guard 0x57dba60. The two paths
  use the same channel slots. The deque passes the address eight bytes
  beyond the start of its entry to the final cleanup. The tree passes
  the value itself. Both have separate second-sender and tail helpers.
* 0x5b22940 has the same 255 fixed bytes as 0x57e35b0. Four calls from
  0x4f35a30 and 0x5b273d0 select it, each in a 176-byte stride loop.
  0x5b92c40 calls both the latter vector drop and 0x51c3c40. A separate
  vector build tests the second 311-byte interval and both callers.
  The vector and deque entry candidates use distinct Rust symbols.
  Swapping the two address vectors fails. The signedness of the key is
  a probe choice. No signed operation here identifies it.
* The first sender, at value +0x50, decrements the channel count at
  +0x1c8. On zero it closes at +0x80 and attempts to wake the receiver.
  Its Arc release goes through 0x64e4cb0 to 0x5a8b950. The slot has
  36 branches from 18 FDEs. The second sender at value +0x78 uses
  0x64e4ca0 to reach [0x5a8c3e0](../RE-001-node115-foundation-channel-finalize/).
  Both use 0x64e4ca8 for the adjacent counter Arc. The two queue
  readers at 0x5819b20 and 0x5819960 consume 24- and 8-byte items.
  The first tests a dword at item +0 and releases the owner at +16
  via 0x64e4cb8. This agrees with the independent
  [handoff trace](../RE-017-node115-replay-timed-carrier-handoff/).
* [up.rs](up.rs) uses a NonZeroU32 niche and Arc of a byte vector.
  [nested.rs](nested.rs) pairs the counted senders with a tail holding
  a deque and a deque/tree choice. The types explain these layouts.
  The tag meaning, other fields and original type names are unresolved.

## Denominator impact

Of 20 complete comparisons, four were absent from the reference registry.
0x51c3c40, 0x57e35b0, 0x5b22940 and 0x5a8b950 cover 1,420 bytes,
1,250 raw equal and 1,212 fixed. Treat them as three shared drop glue
specializations and an alloc finalizer. The other 16 are controls.

The [frozen eight-way review](../RE-001-node115-consensus-read-drop/review.tsv)
includes six of the controls under consensus. Each of the three entry
destructors is the sole observed direct caller of one pair.

| Caller | Second sender | Tail |
|---|---|---|
| 0x51c3c40 | 0x51af5c0 | 0x51c87d0 |
| 0x57e35b0 | 0x57d6fe0 | 0x57e5c90 |
| 0x5b22940 | 0x5b0a910 | 0x5b29300 |

These 1,323 bytes implement generic cleanup. Each sender matches five
FDEs even with the same ordered destinations. Each tail matches six.
I propose holding these six specific intervals out of first-party
consensus pending stronger owner evidence. [inventory.log](inventory.log)
shows the resulting bounded counts for all eight components. Consensus
falls from 725 to 719 intervals, with 170 raw, 513 relocation-qualified,
one unequal extent and 35 open. The combined review falls from 10,318 to
10,312. This is a sensitivity check on a frozen roster. It does not
replace later registrations or establish exhaustive ownership. No
registry, total_function_windows or acceptance gate change.

## Comparison and limitations

[offline.log](offline.log) covers 6,289 distinct bytes. 5,858 agree raw,
and all 5,769 outside 130 four-byte relocations agree. There are zero
whole raw-equal bodies. All 20 comparisons use complete STT_FUNC sections.
Only zero PC32, PLT32 and GOTPCREL fields with addend -4 are masked.
Each field must reach the ordered destination with the expected operand
form. The script checks symbol consistency across builds, including
through the GOT. It scans all equal-size FDEs and preserves every fixed
hit and reference vector. No extra count for compiler copies or unselected
hits. Every single byte low-bit mutation, truncation and extension fails.

The two Tokio Locations match block.rs 361:36 and list.rs 416:45 under
the sync/mpsc suffix. Path prefixes and lengths differ. Iterator Locations
match the complete rustc paths and records. LSDA bytes match. FDE checks
exclude CIE, PC and LSDA pointers. The iterator object adds four trailing
zero bytes and differs in its length field. Personality, vtable dispatch,
allocator internals, cross-build placement and whole-ELF identity stay open.

The comparisons combine separate codegen experiments. Flattening the
sender pair gives 464 versus 470 bytes. Default inlining gives 491 versus
311 for the deque entry. Four codegen units give 958 versus 938 for the
iterator. Three recover all 906 fixed bytes at 0x51e48d0. The channel
finalizers both measure 164 bytes in the tree build. The separate
channel build uses the earlier finalizer experiment's LLVM controls.
These settings make no claim about a single original build.

## Replay

Run at repository root with Linux x86-64, Cargo and rustc 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The two existing locked
dependency graphs provide Tokio 1.53.1 and tikv-jemallocator 0.6.0.
[build.sh](build.sh) records all options. Static comparison only.

```sh
set -eu
p=research/work-items/RE-001-node115-client-value-drops
mkdir -p work
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/values" "$d/deps"
    python3 -B "$p/compare_values.py" "$d/values" >"$d/values/run.log"
    diff -u "$p/offline.log" "$d/values/run.log"
done
python3 -B "$p/inventory.py" >work/client-inventory.log
diff -u "$p/inventory.log" work/client-inventory.log
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_{gossip_rpc_connections_local_state,gossip_rpc_request,node_runtime_high_rpc_reply}_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to each packet Python invocation to regenerate records
and the member list. Next follow the insertion and conversion callers
0x51d6870 and 0x5b92c40 back to 0x4ddc860.
