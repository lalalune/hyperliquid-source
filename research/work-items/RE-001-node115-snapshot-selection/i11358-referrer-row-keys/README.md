# RE-001 #11358 · Do the referrer row keys use the canonical address callees?

Node runtime / info-api, cross-module static analysis. Linux x86-64 #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit 9e4cea42d5fdd11d2bdfa424f58123a3fd985f2e.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-writer binds the two sequence writers.
The FDE twin entries for 0x2297f40 and 0x22962a0 leave their destinations
unverified. Their relocation records describe the canonical 0x41d3a50.
This replay checks both actual address elements and the key/value split.

* ELF VAs 0x252c575 and 0x225059f advance ring rows by 80, passing
  the base as key and base+24 as value. The alternative tree paths call
  the same 0x238d500 and use RAX and RDX separately. JSON saves them
  at +0x68/+0x60 and reaches 0x2630fd0 then 0x273ab80 on success.
* The RMP count shift at 0x2250420 leaves flags live across the iterator
  copy. JNE at 0x225045f selects the buffered setup starting at 2^32
  rows. For 2^32-1 the shift yields zero and the header must succeed
  before the sentinel 2^63 is saved. The other setup saves 128 after
  allocation. The first row tests the saved word at 0x22505ef.
  The sentinel path calls key 0x2297f40 then value 0x273a730.
  The alternate path calls 0x22962a0 then 0x2739fc0. RBX and R12 hold
  the two pointers. This is conditional control flow, with no claim
  that a CLI input can reach the large-count arm.
* Both keys and JSON use slot 0x64e4d08 -> 0x2eabb50. The observed
  arguments are 42 bytes of capacity, 20 bytes of input and trim flag
  zero. The formatter writes 0x7830 little-endian, keeps the high nibble
  even for zero and indexes lowercase digits at 0x455d40. Thus the key
  is fixed-width 0x plus 40 digits. The four bytes between key and
  value remain uninterpreted. The value destinations agree with the
  fees ReferrerState windows, distinguishing this from L4 output.

## Implementation and comparison

Replayed existing Rust evidence, no new build. trace.txt records complete
FDE hashes, selected original instructions, raw differences and bindings.
Each RE-010-node115-action-address-elements rebuilt.hex comparison gives
340/357 raw and 337/337 outside five four-byte PLT32/GOTPCREL fields
at offsets 72,141,185,250,261. The two indirect calls agree with the
canonical destination. All three direct calls per body differ.

| RMP role | Canonical | Sentinel | Buffered |
| --- | --- | --- | --- |
| array length | 0x3d50270 | 0x25e7940 | 0x25e7c10 |
| unsigned integer | 0x3d517e0 | 0x25e9c70 | 0x25e9f10 |
| string | 0x41c6110 | 0x25e8750 | 0x25e8bf0 |

The six actual destinations match 4397/4397 bytes of RE-002-node115-rmp-encode-link
linked-code.bin without masks, using its existing placements. The table
covers all calls in the key bodies including branches skipped for some
tuple states. It does not assert every call executes per key.

## Reproduce

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7 Intel.
Run at repository root. No captured execution. Text offsets subtract 4096.

```sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-row-keys
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
```

Runtime logs: trace.txt. All six in-memory substitutions of canonical
direct callees preserve the masked comparison and fail the binding check.
Controller may annotate the two existing dependency twins with these
destinations. No new byte coverage, gate or full ELF claim. Next check
whether the returned collection from 0x2daff70 constructs the same
row offsets on both storage paths. Producer, iterator internals, complete
value semantics, unwind and offline restoration remain open.
