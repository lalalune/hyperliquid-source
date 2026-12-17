# RE-012 #3911 | Which chunk writes register a driver tick?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c45da4bb359d2dda5c339012ae037a8fc6d0e2bd. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/registration.rs. Stable
Cargo.lock. Historical deadline-overflow/tests.log hashes its original
source. This packet replays the extended program and records its new hash.

## Reproduce

Run from repository root with Python 3, Capstone, GNU readelf and
Rust 1.95.0. Versions in tests.log and static.log. No node execution.

```sh
p=research/work-items/RE-012-node115-owned-frame-send/lazy-registration
bash "$p/run.sh" >/tmp/registration-tests 2>&1
sed -e "s|$PWD|<repo>|g" -e 's/ *$//' /tmp/registration-tests > "$p/tests.log"
python3 -B "$p/registration.py"
make verify catalogue-check
```

## Evidence

static.log gives seven FDE hashes, focused ELF VA disassembly, bytes
and relocation edges. Follow 0x5ab689a through 0x5ce94c0. Both the
call and tail dispatch through 0x64e0858 reach 0x5cf2d30. After budget
admission, timer +16 equal to 2 enters initialization. The fresh tag
from either deadline constructor (sibling deadline-overflow) becomes
0 or 1, with a retained handle. The first poll passes timer +96/+104
to 0x5cead40. Subsequent polls jump past that call. A budget yield
at 0x5cf2ef4 can skip registration and is excluded here.

At 0x5cead70 add 999999 ns with checked carry before subtracting
the epoch at driver +136/+144. The signed order and borrow logic at
0x5c84210 reverses negative differences and flips the tag using the
16 bytes at VA 0x453aa0. Negative maps to zero. Otherwise combine
seconds times 1000 with the fractional reciprocal multiply and shift.
High limb or low limb at least 0xfffffffffffffffd clamps to that value.
0x5ceae3e passes the resulting tick in rdx to 0x5cea7c0.

Ordinary release and cancellation both decrement the outer handle
before calling 0x5a52490. Tag 2 returns directly. An initialized entry
takes the 0x5ceafd0 call and inner release. The Rust callback owns the
outer handle and its returned poller owns the optional entry.

## Comparison and limitations

Base lacked registration (before.log, cargo test --test registration
with the new tests). Now chunk_deadlines, lazy_timer and TimedSender
compose. tests.log includes 14 passing tests per dev/release profile
and strict Clippy. 24/24 Rust tick outputs match decoded arithmetic,
including epoch underflow, borrow, carry and both cap paths. Checked
rounding overflow panics. Six traces cover immediate completion,
two stalls then completion and pending cancellation. Seven branch
inversions detected. Changing bias, shift or cap leaves 20, 8 or 18
matches out of 24. Base make verify passed. catalogue-check found
shared README.md stale (catalogue.log). No change to shared files.

Inputs assume nonnegative signed-range monotonic timestamps and a
valid enabled driver. The poller supplies readiness. No TLS budget,
driver queue, wake dispatch, native reference counts, ABI, compiled
window, masks or gate claim. Next resolve budget exhaustion and the
wrapper's temporary override before first registration.
