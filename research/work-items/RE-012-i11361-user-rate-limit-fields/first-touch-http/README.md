# RE-012 #11361 · First weighted settlement and repeat readback

Linux x86-64 node #115, action-dispatch / exchange / info-api, ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ef8b01bb0ec12c403a386704d1cb2af44ef46edd.

## Evidence

Change types: non-ui

Proof of change: [split-http](../split-http/) preloaded both touched keys.
Here the touched set starts empty with a poisoned allocation. Cash rows
still exist. A rejected first attempt leaves the root null. On success
the debit at 0x447dd43 reaches 0x370902f for 232 bytes and records 43.
Credit search exhausts the leaf at 0x4477ab0, takes 0x4477cb4 and
calls 0x3708fc0 from 0x4477b23. With a non-null node, 0x3709013 calls
0x3506430 at index one. 0x3506466 skips movement. Stores at 0x35064b4
and 0x35064be append 70 in 4+16 bytes. The leaf count at +230 and
tree count at +16 both reach two and stay there across repeat purchases.
The 180 bytes of unused key space remain poisoned.

Runtime logs: [first.log](first.log) records visited instructions within
the listed FDEs, calls, synthetic balances and arm 22 payloads. History
records allocator calls and insertion indices cumulatively per fixture.

## Implementation and comparison

Test results: 16/16 arm 66 attempts and 8/8 exact offline Rust JSON
comparisons, same outcomes as split-http including the 51686/51687
boundary. Three single-byte mutations corrupt key placement, leaf count
and tree count and are rejected separately. No normalization.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42, rustc and Cargo 1.95.0, prior offline release dependencies cached.

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/first-touch-http
python3 -B "$p/first.py" | diff -u "$p/first.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static instruction interpretation inherits split-http's Rust projection,
clock, Once, comparison and drop assumptions. Allocation returns a synthetic
leaf. No new compiled comparison, registry window or gate. Missing cash
rows, synchronization and internal tree nodes remain open. Next test
insertion before existing keys with a nonempty suffix.
