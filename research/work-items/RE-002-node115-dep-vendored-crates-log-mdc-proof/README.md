# RE-002 #3929 — log-mdc lookup in Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Preflight revision `eaaf1086bdb50388144b27258334bf68aa187587`. Scope is the pattern encoder's MDC read.
The vendor inventory's single src/lib.rs and build provenance's single
.rodata suffix at 0x437ebd both leave the version null. No log-mdc seed
was needed. The new evidence identifies which existing generic bodies serve
that path and tests the public implementation in that caller context.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, make doctor, make verify and make reproduce
passed on the preflight checkout with the probe. Packet replay commands below.
The pinned #115 FDE TSV must exist under work/index. Python needs pyelftools
and Capstone. Only licensed library source is compiled. No node execution.

Proof of change: The 17th signed relative jump-table entry at 0x7defa0
takes the nonnegative first-word case of 0x47385a0 to 0x473874f. It forms
a pair at offsets 0 and 24 and passes writer, default and key captures to
0x474a160 via 0x473878a. The accessor slot 0x6494600 resolves through
R_X86_64_RELATIVE to 0x47381a0, using FS-0x518 with state at +56.
The slow path 0x4752e40 supplies destructor 0x4752fe0 to the indirect
registration call. Destruction marks state 2 and calls 0x47426e0 for prior
state 1. The lookup rejects an unavailable slot separately from an invalid
borrow. The latter edge at 0x474a194 leads to 0x6495178, whose relocated
56-byte filename and coordinates identify log-mdc src/lib.rs line 140
column 22. The published source has borrow() there.

The empty and exhausted branches select the second string at 0x474a2e1.
A successful bcmp selects the bucket value at 0x474a2f6. Both reach the
writer call through +0x48 with the borrow held. Normal return and unwind
decrement the counter. This fits log4rs 1.3.0 pattern/mod.rs lines 666–667
and its optional log-mdc 0.1 requirement. render.rs isolates this behavior
with std::io::Write. It does not build log4rs or establish writer identity.

Runtime logs: [offline.txt](offline.txt) includes FDE hashes, edges, compiler
commands, object hashes, raw difference offsets and two rejected corruptions.
Obtain the public archives once if absent, then replay offline from root.

```sh
curl -fsSL https://static.crates.io/crates/log-mdc/log-mdc-0.1.0.crate -o work/mdc.crate
curl -fsSL https://static.crates.io/crates/log4rs/log4rs-1.3.0.crate -o work/log4.crate
p=research/work-items/RE-002-node115-dep-vendored-crates-log-mdc-proof
python3 "$p/verify.py" work/mdc.crate work/log4.crate >work/mdc.replay
diff -u "$p/offline.txt" work/mdc.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Comparison and limits

The crates.io index checksum for log-mdc 0.1.0 matches the pinned archive
(MIT/Apache-2.0, Steven Fackler, no dependencies). rustc 1.95.0 -O with
16 probe codegen units produced the following comparisons. Each mask is
exactly four bytes per object PC32, PLT32 or GOTPCREL field with addend -4.
Addresses are ELF VAs. All three windows already have catalogue entries.

| Body | Size | Raw equal bytes | Equal outside relocation fields |
| --- | ---: | ---: | ---: |
| 0x474a160 LocalKey::with | 524 | 490 | 488/488 |
| 0x4744490 hash_one | 363 | 351 | 347/347 |
| 0x4752fe0 destroy | 37 | 25 | 25/25 |

The catalogue's node115-w2-thinlto-474a160 reports 502 raw and 500
outside 24 masked bytes. This independent relocatable object also has
unfilled fields at +151, +509 and +520 (bcmp, TLS failure and unwind).
The verifier checks all nine lookup destinations separately, including
GOT/PLT imports and both location coordinates. It rejects a changed branch
and a redirected hash call even inside the mask. No raw-equal body or
additional registration is claimed.

The probe's slow candidates are 63 and 306 bytes versus 297 native.
An exploratory single-object -O build inlined lookup into a 899-byte
render. These negative results leave optimization context open. Helper
transitive calls, panic implementations, display callback, writer vtable,
TLS initialization and source path prefixes remain outside equivalence.
Compatibility supports 0.1.0 for get. Private edits elsewhere, other APIs,
exact lockfile, flags and whole-ELF identity remain unknown.
