# RE-007 #3916 · Connected position readers on a first user miss

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned base `09bf261800fdc7f994a4165cc7a2968f48cd5aab`. The shared checkout
was at `40424643cc86952f4562ce63590573c95ee25cf4` on first inspection.
The assigned crate and fp-fees catalogue were unchanged from the base.
Only `src/node115-risk-position-readers/connected/src/lib.rs` changes outside
this packet. The parent comparison model retains its tree default.

## Finding

The open initializer question in
[the connected comparison](../RE-007-node115-part-risk-50-proof/README.md)
matters even though the old fallback gave the same public result. Its
empty tree skipped the ring search. The connected LazyLock now constructs
an unallocated deque and preserves the other observed words.

* At 0x44895f0, 0x446bcd0 and 0x448a370 the readers call 0x4716be0 with
  house+0x60. Count zero at map+0x10 leads to 0x4716c95 and a null return.
  Each reader tests the Once word at 0x64fdaf8 before selecting the record.
  The cold path saves the lookup result and passes the address of the
  static through two stack slots. Its fourth argument is 0x648c498.
* The ELF relocates slot 0x64df9f0 to 0x5c87d50. With initial state 3,
  force=1 and successful uncontended cmpxchg, state becomes 1. At 0x5c87e44
  the call uses vtable+0x20, resolving to 0x44db370. This distinguishes
  it from the similar method at +0x18. The closure calls through the
  first word of 0x64fda80, relocated to 0x44e9f40. It copies all 120
  result bytes back in place before the state exchange to zero.
* The 77-byte constructor writes capacity 0, pointer 8, head 0 and
  length 0. The remaining defined bytes are zero except for the words
  8 at +0x30 and 0xf6401a at +0x68. These offsets are relative to the
  user state. The last store at +0x70 is only four bytes wide.
* On the null return, cmovne leaves the static selected. Negating zero
  does not overflow, so jno takes each reader to 0x455cb20. The zero
  length branch reaches 0x455cc39 with eax=1 and returns edx=0 without
  reading a pair. The callers test al bit 0 and clear eax. The inferred
  Rust results are two signed zeros and None. No payload is inferred
  for None.

## Evidence

From the repository root with the #115 FDE index and vendored dependencies
present, run offline with Python 3.12, Capstone 5.0.7, pyelftools 0.33,
Cargo and rustc +1.95.0 with the x86_64-unknown-linux-gnu target.

```sh
p=research/work-items/RE-007-i3916-late25-connected-position-proof
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
```

Test results: macOS arm64, two native connected tests passed in each of
debug and release. The verifier builds locked offline with one job and
emits a release Linux object with one codegen unit, without linking it.
The isolated replay used a temporary root under work with a copy of the
prior fees bodies at the catalogue path. No captured executable ran.

Proof of change: The verifier reads eight actual FDE records using the
index as locator, decodes the bodies and checks the selected edges.
It checks both hashes and compares the earlier fp-fees body directly
with the ELF (77/77). For the new connected object it follows EMPTY's
relocation and interprets the constructor stores independently. All
116 target-defined bytes agree. The 66-byte Rust body differs at 59
offsets including absent bytes, with no masks. Raw bodies, differences
and the defined image are in [offline.log](offline.log). Flipping the
capacity immediate at 0x44e9f4e to one fails the store comparison.

The earlier part-risk-50 probe also passed its three CFG comparisons,
six helper checks and three controls in a temporary copy adapted to
build Linux dependencies with one job and emit objects without linking.
Four static parent tests passed. The separate Linux linked parent
rebuild was outside this macOS check.

## Limits

The proof assumes normal unpoisoned first use without contention.
Bytes +0x74 through +0x77 are unwritten by the constructor. The Rust
word model zeroes them. Trailing field identities, position +0x30 units,
concurrent and panic paths, exact connected code generation and whole
node equivalence remain open. No new window or gate is claimed.
