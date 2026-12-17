# RE-008 #3926 consensus 21 · flat source keys

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested on base 73554a0fc5dfef8d45202e6e06b6f009c626c443 plus this patch.
The stake-count-gate packet starts its logical Rust path with two slices
of keys. This change reconstructs their flat storage projection before
deduplication. The new standalone flat.rs uses the dependency-free crate's
Key type. tests/flat.rs passes projections to evaluate. The existing
adversarial tests challenge saturation, ties and float behavior and the
prediction test replays 18 rows.

## Observations

Linked ELF VAs, half-open. verify.py reads the two actual PC-relative FDE
records at the indexed offsets, checks CIE linkage and ranges, decodes all
1,975 bytes with Capstone and checks direct jump destinations against
instruction boundaries. See offline.log for selected raw instructions.
These linear partitions include cleanup paths and do not imply reachability.

At 0x28aa06a NEG/JNO selects the flat path unless the header word is
2^63. After the stake result branch at 0x28aa1c6 the second header at
+32 uses an explicit sentinel comparison. Flat blocks 0x28aa099 and
0x28aa206 load +24, skipping +16 on zero. Otherwise CMOVAE and SUB
subtract the header word once from +16 when unsigned greater or equal.
The next two subtractions form remaining space and excess. JA selects
a second span only on positive unsigned excess. LEA and SHL scale by
3 times 32 and add the +8 base. Tag 2 and two pointer pairs at stack
+8/+16 and +24/+32 go to 0x22bdfa0 via 0x28aa136 and 0x28aa2a3.

The collector switches to the second pair on exhaustion (0x22be00b
and 0x22be202), advances by 96 at 0x22be035 and 0x22be223, and loads
bytes 16..20 and 0..16 at 0x22be05b/62 and 0x22be251/25b.
The loop's exhausted second pair branches to 0x22be2e4.

## Interpretation and limits

Model the four words as capacity, base, head and length. For positive
length the byte-span oracle uses reduced head h, first end min(h+len,cap)
and second end max(h+len-cap,0). Rust instead chains suffix and prefix
rows and takes len. Zero length ignores head. The borrowed slice requires
initialized slots, len <= capacity and for nonempty input head < 2*capacity.
The extra lap tests the observed arithmetic without asserting those heads
occur. None outside this domain is a safety choice. No target error behavior
is inferred. The probe compares synthetic keys to a manual static dataflow
model with decoded scales and cursor increments. Both arms share arithmetic.
No captured code runs. No tree path, allocator, sort, protocol transition,
native ABI, compiler identity or registerable byte window is claimed.
0x28aa050 remains an unregistered lead. No gate changes.

An initial lib.rs integration failed make verify because the earlier
packet hashes lib.rs. Restoring that source preserved the pin. The new
module is consumed by path in the test and probe, outside the public API.
The test materializes both slices before evaluate and makes no lazy
projection claim.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed with the original pin.
Both Rust profiles passed five tests each. Reproduce from root on Linux
with Python 3.12, pyelftools, Capstone 5.0.7 and rustc 1.95.0.

    make doctor
    make verify
    cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-stake-count-gate/Cargo.toml
    cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-stake-count-gate/Cargo.toml --release
    p=research/work-items/RE-008-node115-part-consensus-21-proof
    python3 -O "$p/verify.py" >work/replay21.log
    diff -u "$p/offline.log" work/replay21.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Proof of change: Exhaustive lengths and heads within the stated domain
through capacity 24 give 10,401 sequences per field including 4,600 wraps
and 600 positive exact ends. Zero mismatches. A private opcode mutation
77 to 72 at 0x28aa0be bypasses the digest and fails the split-edge check.
The integration test distinguishes keys differing only at byte 19,
checks independent field selection and rejects excessive head and length.

Runtime logs: offline.log records the static comparison and negative
control from python3 verify.py. rust.log contains focused cargo results.
