# RE-011 #3918 Reading the two native book side representations for 0x0808

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a0c5fbcccc1530f786690dabdd83e6efac3e3744. How does the fallback
obtain both signed first levels from the book vector?

## Reproduce

From the repository root at the packet revision, Linux x86-64,
unchanged src/evm/Cargo.lock and tool versions in offline.log

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-book-containers
bash "$q/replay.sh" >/tmp/sides.log && diff -u "$q/offline.log" /tmp/sides.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 18 tests in each profile. Both match 400/400 first-level pairs, stored prices and ABI results and reject 7/7 malformed snapshots.
Proof of change: ../spot-book-median required two supplied keys and passed 17 tests. SpotBook::from_snapshot in src/evm/src/precompiles.rs selects a book and follows both side headers in safe Rust. oracle.rs uses it inside execute_spot_read_precompile.
Runtime logs: offline.log records static ELF VAs, FDE bounds (end exclusive), relocation targets, raw instructions, fixture hash and offline checks. No captured code ran.

0x38e3870 passes context+0x28's pointer. The fallback 0x3c1184d
checks length at +16 and indexes +8's allocation at 288-byte stride.
0x38d279a and 0x46df48a place the two sides at +0xa8 and +0xc8.
The book's +0x108 load at 0x38d27eb supplies the stored price.

- Except for bit 63 alone, word zero is ring capacity. The two runs
  start at 0x46df3a1 and 0x46df4c2. For nonempty valid rings the
  first slice starts at head times 136, even across wrapping. Only
  the first qword is consumed. Empty slices yield zero.
- The sentinel selects root, height, length. The iterator starts
  without a cursor. 0x46df473 and 0x46df585 both call 0x37c5dd0.
  Zero remaining returns null. 0x37c5e17 descends at +0x5e8 once
  per height, including eight-step blocks. A nonempty leaf has a
  u16 count at +0x5e2 and returns key zero at +0x588 (0x37c5fa1).
  This confirms the RE-014-book-impact-walk-115 layout for this caller.

## Comparison and limitations

vectors.py extracts strides, sentinel and offsets with Capstone using
.text VA minus 4096. Sparse synthetic reads cover four indices and
all pairs of ten side cases (two empty forms, four ring heads and
tree heights 0, 1, 2, 8). Skipped records are filler. A widened
mean checks the ABI word. During development head 3 with capacity 3
failed as expected and fault 5 accidentally wrote a valid leaf count.
Corrected fixtures use capacity 4 and explicitly write 12 for fault 5.
Controls include bad head, count, pointers, height, leaf size and null
child. Rust tests add overflow and truncation.

None on invalid snapshot is adapter policy. The target assumes valid
containers. This checks the traversed subset in one contiguous image,
excluding full tree validation, later iterator steps, native panics,
compiled identity and masks. No registration or gate requested.
Next trace the paired pricing decision via 0x3c11754 and 0x3c11785.
