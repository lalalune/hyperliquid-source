# RE-005 #3907 ClientBlocks first-row failure through RPC cleanup

Serialization, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and Rust base 710632355a3feeb7a764cd46e9a3f2ffc1c2eb43.

## Reproduce

From repository root on Linux x86-64 with Bash, Python 3.12.3,
Capstone 5.0.7, Cargo and rustc 1.95.0. Reuse the sibling's two locked
offline release builds. Only Rust probes run natively.

    set -eu
    d=research/work-items/RE-005-node115-serialization-behavior-emulation
    bash "$d/rpc-vector-length/build.sh"
    python3 -B "$d/rpc-vector-first-row/row.py" work/i3907/length-{a,b}/probe >work/i3907/row.log
    cmp "$d/rpc-vector-first-row/offline.log" work/i3907/row.log
    (cd "$d/rpc-vector-first-row" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The previous packet stopped before nonempty allocation.
The response at VA 0x5aac7c0 loads 0x5ab7f10 at 0x5aac96c. Static
replay observes this exact r14 at 0x5825046 after returning 16 bytes
of budget. The callback reaches 0x4fbad90, 0x4fb7760 and 0x5821020.
The latter calls 0x5821540 twice, reserving 32 bytes per four words,
then charges one recovery byte. This agrees with BlockSignature::decode
in src/bincode-fork/src/de.rs even when only the first group fits.
On error the vector copies the active error, calls 0x5b4c550 with no
completed rows, then releases the buffer before returning to RPC.

Runtime logs: offline.log event indices correspond to the subsequent
limit, prior, wire, remaining, charge and active result rows in order.
Events show allocation size and charge, callback VA and charge, word
call sites, cleanup call site and release size and charge. Only the
allocator and release are modeled, via RELATIVE slots 0x64df480 and
0x64df4a0. A synthetic nonnull pointer is returned and checked at
release with rdx zero. No allocation contents are needed. The initial
request and release both use 16 * min(count,65536), while the initial
charge includes all rows. Rust uses a different inline representation.
Only wire results, remaining bytes and charges are compared to Rust.

Test results: Both builds matched 181/181 cases. Counts 1, 2, 65535,
65536 and 65537 cover each truncation position through recovery,
short fc, long ff, exact and short budgets and second-group overflow.
Count 2^60-2 reaches first-group overflow. Mutating the cap, refund
or release scale changes the trace. Raw comparison against existing
serialization and transport placements matches 11 complete FDEs,
5042/5042 bytes without masks. The 291 bytes at 0x5821020 and 180
at 0x5b4c550 have target hashes and visited instructions only.

No registration or gate requested. Allocator internals, successful
rows, nonempty cleanup and component identity remain open. Next compare
the full 0x5821020..0x5821143 two-group reader to compiled Rust.
