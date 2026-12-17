# RE-004 / #3913 — which fee scaler failures release storage?

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Research base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c, replay
5f654c077e40aeffc077e73d88bd349e59e6fe55. MIT. Static only.

## Reproduce

From the root with Python 3.12.3 and Capstone 5.0.7 on Linux x86-64

```sh
p=research/work-items/RE-004-fee-active-scaling-rust-115/overflow-unwind
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
sha256sum -c "$p/MANIFEST.sha256"
```

## Evidence

Change types: non-ui

Test results: make doctor and make verify catalogue-check passed on the research base.
The replay checks the entire image, signed PC-relative FDE/LSDA pointers, four
ULEB call-site entries, three cleanup destinations and five indirect call edges.
Replacing the first landing pad with the inner pad fails the table check.
One flipped bit per reference body breaks each raw comparison.

Proof of change: The parent stops at three first calls. The original ELF VA
range [0x46a6860,0x46a69cf) now has all three overflow edges associated with
the actual exception table at 0x347030 via CIE 0x103d604 and FDE 0x12bb010.
LPStart defaults to the function start. All actions are zero.

| checked field offsets | call | landing pad | release predicate on RBX |
|---|---|---|---|
| +60, +68, active +08 | 46a6973 | 46a69a2 | twice RBX modulo 2^64 is nonzero |
| active +40 | 46a6991 | 46a6999 | RBX is nonzero |
| +70 | 46a6982 | 46a69a0 | jump to 46a69a2 |

Offsets and VAs are hexadecimal. RBX and R14 are saved from +28 and +30
before any check. The inner multiply requires RBX different from 2^63
(neg/jo or neg/jno). Hence all reachable cleanup paths skip both zero
and 2^63. Otherwise 46a69be calls sdallocx with R14, RBX shifted left
five modulo 2^64, and zero flags. Even a raw count of 2^59 takes the
call with size zero. This does not establish valid allocator inputs.
The exception word in RAX is preserved across that call and forwarded
in RDI to 63f0a50 via 46a69ca. This is conditional on unwinding and
the release returning. A diagnostic returning normally would hit UD2.

Runtime logs: [offline.log](offline.log) preserves the full 367-byte decode,
LSDA, Location (compute.rs line 45 column 42), relative relocations, unwrap
message and raw linked comparisons. The common 64df830 slot resolves to
core option unwrap_failed which passes the Location in RDX to core panic.
The release slot 64df4a0 resolves to jemalloc _rjem_sdallocx.

## Implementation and comparison

Rechecked existing RE-002 linked references at logged file offsets for
node115-std-1680c10, node115-std-1680e60 and node115-native-w3-tls-0320.
3/3 complete dependency bodies raw equal (208/208 bytes, no masks).
No new compilation, first-party byte registration or gate requested.
The scaler's source ABI, runtime panic strategy, transitive panic/allocator
effects, unwind implementation and fee units remain open. Next trace
whether the caller releases the same storage on distribution unwind.
