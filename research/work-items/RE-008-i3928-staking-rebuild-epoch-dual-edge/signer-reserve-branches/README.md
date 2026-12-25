# RE-008 #3928 signer reserve failure branches

Staking diagnostic dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a2f17aa274ffbfff830af6b57f7d45d7c8f16bb2. MIT static comparison.
Rust sysroot code retains upstream licensing.

## Evidence

Change types: non-ui

Test results: Linux x86-64 rustc 1.95.0, GNU ar 2.42, Python 3.12.3,
pyelftools 0.33. Run from repository root with assertions enabled.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/replay.sh"
p=$d/signer-reserve-branches
python3 -B "$p/check.py" >work/i3928/branches.log
cmp "$p/offline.log" work/i3928/branches.log
sha256sum -c "$p/MANIFEST.sha256"
~~~

Used --reuse-deps with sibling locked inputs and threshold 160.
Both builds yielded archive SHA-256
7fe283517b74834dc7506410bdce52c37e5a0fd3e9b5dc97fbec2a4b47dbeea7.
Runtime logs: offline.log, static only, complete selected ELF VA ranges
from parsed FDEs, original bytes, object names, RELA and placed bytes.

Proof of change: the prior writer replay ended at reserve. Its call at
0x5c7f89d selects the 206-byte std finish_grow specialization. The
four allocator slots resolve in order to 0x635a790, 0x635a7a0,
0x63577f0 and 0x6355830. The two error edges name one alloc symbol.
At 0x141e268 the zero first argument falls into capacity_overflow.
The other branch calls handle_alloc_error. Two consecutive argument
swaps in distinct 19-byte functions lead to the rust_oom slot. Their
first 15 bytes coincide but exchanging the placed bodies fails.

Five complete functions, 255/294 bytes raw, 294/294 after placing
11 signed PC-relative fields with addend -4 and no mask. Moving each
destination by one fails. The 17-byte message, 24-byte location
(raw_vec/mod.rs line 28 column 5) and 81-byte terminated path agree
raw with a separate RELATIVE check on the path pointer. All compared
slices reject truncation and a bit flip per byte.

Existing catalogue dependency rows include 5c8b9f0, 141e264 and
141e251. This links the specific archive to both exits. No additional
staking registration or gate. Allocator implementations, rust_oom
body and actual runtime reachability remain open. Next compare the
payload and reserve exception records against this archive.
