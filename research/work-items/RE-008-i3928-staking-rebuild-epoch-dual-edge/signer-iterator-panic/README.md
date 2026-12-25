# RE-008 #3928 signer iterator panic locations and unwind entry

Component staking. Static Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c926ceed1605c77df2b452bfb0609bce3e08f70f. MIT replay.
The signer-error-dispatch comparison stopped at two anonymous pointers
and the unwrap slot of the iterator called from 0x36c8673. This checks
the actual objects and dependency members in that same archive.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ar 2.42, Python 3.12.3 and
pyelftools 0.33. Run from repository root with assertions enabled.

```bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/replay.sh"
d=$p/signer-iterator-panic
python3 -B "$d/check.py" >work/i3928/panic.log
cmp "$d/offline.log" work/i3928/panic.log
sha256sum -c "$d/MANIFEST.sha256"
```

Measured with the two equal ThinLTO builds recorded in signer-unwind
(--reuse-deps, same pinned manifest, lock and source across the pull).
Library members are the rustc toolchain dependencies in the staticlib.
No claim of independently building the sysroot from source.

Proof of change: the object PC32 and GOTPCREL fields place both 15-byte
diagnostic sequences at ELF VA 0x37c573b and 0x37c574a. Their Location
records at 0x646ebd8 and 0x646aa60 agree raw, including the zero pointer
fields. R_X86_64_64 in each object references the shared path. Target
RELATIVE entries both resolve to 0x43a956. The initial 95-byte symbol
assumption failed. The string slice is 95 bytes and the full 96-byte
symbol including NUL matches. The source coordinates are navigate.rs
534 column 47 and 161 column 36. Only the first call falls in the
cleanup interval recovered in signer-unwind. No reachability claim.

| Complete dependency FDE start | Symbol | Raw equal | Placed equal |
|---|---|---:|---:|
| 0x1680c10 | core Option unwrap_failed |17/25|25/25|
| 0x1680e60 | core panic |14/18|18/18|
| 0x1680e80 | core panic_fmt |40/44|44/44|
| 0x5c826c0 | std rust_begin_unwind |26/29|29/29|

Zero raw-equal functions, four relocation-qualified, zero unmatched.
Recompute all five signed displacements using the recorded destinations
and -4 addends, without masking. Check the 43-byte message and each GOT
RELATIVE separately. All 187 data bytes agree raw. The replay rejects
swapping the two locations, truncation and one bit change per byte of
each data record, placed function and iterator tail.

Runtime logs: offline.log includes original object bytes, placed bytes,
target bytes, archive member hashes, FDE bounds and relocation edges.
No captured execution. Treat these as shared rust-core and rust-std
edges only. No additive staking window or gate is proposed. The final
slot 0x64ec5d8 reaches 0x5c78380. Its backtrace wrapper identity remains
inferred from the source relocation. Next compare that wrapper and its
panic handler dependency. Whole-node link layout remains open.
