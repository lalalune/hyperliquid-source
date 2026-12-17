# RE-015 #3909 • Duration promotion bulk insertion and left rebalance

Component constants. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cf0963c0a03032453608add5a655f679eb2747e9. Static only.

## Evidence

Change types: non-ui

Proof of change: node115-rsc-353a200 has 1432/1459 equal bytes in
RE-002-node115-sysroot-imports-link record 493. An independent nested
price key build reproduces the unlinked symbol hash and the entire
prior 11-field placement. The last seven fields now resolve as follows
(offsets from ELF VA 0x353a200).

| Offset | Source object binding | Verified target VA |
|---|---|---|
|195 hex|DedupSortedIter::next|0x3654490|
|4cc hex|BalancingContext::bulk_steal_left|0x3524c90|
|50b hex|len > 0 assertion text|0x797cfc|
|512 hex|node.rs line 367 column 9|0x6465038|
|536 hex|idx < CAPACITY assertion text|0x4585c0|
|53d hex|node.rs line 698 column 9|0x64650b0|
|563 hex|node.rs line 240 column 77|0x64650c8|

The map collector calls this body at 0x387e835. The bulk loop calls
the sorted iterator at 0x353a394, checks capacity 11 at 0x353a3ac
and 0x353a3cf, and requests 640, 544 or 640 bytes through r13 at
0x353a3ed, 0x353a441 and 0x353a475. Its 0x353a6cb call reaches the
left balancing helper. Both direct Rust destinations match compiler
symbol references and complete independently compiled functions.
This extends the promotion branch in src/node115-spot-mark-codec/src/entry.rs.

Runtime logs: offline.log preserves the negative control, complete
target FDE disassembly, symbol bytes, relocation ledger, dynamic slot
checks, source data and final code. No captured or probe execution.

## Reproduce

Run from root with work/ present. Python 3.12.3, Capstone 5.0.7 with
detail, GNU binutils 2.42, stock rustc 1.95.0 on Linux x86-64.
MIT standalone probe with sibling map.rs and collector.rs, sysroot
MIT OR Apache-2.0, no Cargo dependencies.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-bulk-push
rustfmt --edition 2021 --check "$p/bulk.rs"
python3 -B "$p/check.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: without split_off, ThinLTO emits 2100 bytes with
inlined balancing. Adding an exported split_off use keeps the shared
balancing code separate. This tests compiler context only and makes
no claim of a split_off operation in the price logic. Both fresh
builds agree on symbols, bytes, references and referenced panic data.

| Complete ELF FDE, exclusive end | Raw differences | S-4-P fields | Placed equal |
|---|---:|---:|---:|
|0x353a200..0x353a7b3|71|18|1459/1459|
|0x3524c90..0x352500b|68|17|891/891|
|0x3654490..0x365460f|0|0|383/383|

No masks. Check all six message byte strings and seven Location
records including compiler path bytes via RELATIVE addends, lengths,
lines and columns. Reject 2733 single-byte flips and three truncations.
Addresses are placement inputs. GOT slots, dynamic imports and unwind
PLT are checked separately. Allocator ABI is a compile-only model.
External implementation behavior, original compiler context, unwind
metadata and whole-node linkage remain open.

Controller proposal: replace the partial rust-alloc candidate
node115-rsc-353a200 with this complete placement. Preserve the prior
record. No duplicate credit for either callee or new gate requested.
Next test whether a shared sort instantiation in a separate Rust crate
reproduces the collector's indirect large-sort call.
