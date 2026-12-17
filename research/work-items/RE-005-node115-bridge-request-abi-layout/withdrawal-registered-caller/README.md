# RE-005 #3917 bridge registered withdrawal caller

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 357d1decb3879ee381af898cff97bd0456bd8129.

## Reproduce

From the repository root run

```sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout
for part in withdrawal-registered-caller withdrawal-contract-lookup withdrawal-recovery-digest withdrawal-tracked-wrapper
do
    bash "$p/$part/run.sh"
done
```

The first log and sibling result lines are in [offline.log](offline.log).
Versions, source digests, build flags and Cargo.lock are recorded there
or in run.sh. Checkout prefixes and trailing spaces stripped. Offline
synthetic fixtures and static ELF analysis only.

## Evidence

Change types: non-ui
Test results: 19 Cargo tests per profile. Each of rustc opt 0 and 3 matched 1,196,208 bytes for 4,212 cases.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs previously accepted a resolved contract or injected conversion. process_registered_withdrawal now consumes the mode and detached registry at the caller and preserves the request hash on both lookup branches.
Runtime logs: [offline.log](offline.log)

ELF VA 0x44d727d excludes unsigned amounts at or above the bound.
0x44d72db selects tag five and 0x44d72df forwards DL. At 0x4526e5a
the first producer enters 0x4526230. Signed table displacement at
0x7d371c lands at 0x45267ed. The call to 0x44e96a0 and the absorb
and finalize slots at 0x4526921 and 0x452694f precede the return to
the mode formatter. The request hash must therefore run before the
lookup even on a miss. See withdrawal-contract-lookup for the four
formatter arms, both trees and the Option unwrap location. A zero tag
at 0x4526ef2 takes 0x45270af before the connection hash. A present
all-zero address still goes through the digest and recovery boundary.

For hits, withdrawal-recovery-digest establishes the fixed schema
and domain records. The caller compares the recovered address before
0x44d749a (slot to 0x36ca5b0). A matching second result and pair
reach 0x368acd0. See withdrawal-tracked-wrapper for the inner
selection proof. This probe compares the first hash, final digest,
callback reachability, full 112-byte output, selected key and stored
signer plus 72 auxiliary bytes. Outcome codes 0 through 3 distinguish
early return, caught unwrap, absent epoch and selection.

## Comparison and limits

Use four modes, nine paths and 117 inputs per combination (guard
minus one, equality, plus one and every ninth bit of a 128-byte
fixture). One sampled bit flip per combination also puts the
word above the bound. The log counts 108 guard exits, 912 missing entries and 3,192 complete hash paths.
Wrong network and a high-bit packed-name change independently reach
the panic. Other controls induce recovery error, last-byte mismatch,
wrong high tag byte, missing pair, missing epoch and zero contract.
The probe catches only the independent Rust panic and checks its text.
The ten hash calls on success count logical stages, not machine calls.

No native unwinding, registry initialization, conversion formatting,
signature recovery or signer lookup implementation claimed. Recovery
and signer replies are initialized synthetic snapshots. No byte masks,
registration or gate requested. Next trace the success and failure
payload writes of 0x36ca5b0 into the 0x44d749a return buffer.

At the base revision make catalogue-check reported shared README.md
drift. The optional OpenSSL Keccak probe was unavailable. The digest
replay used the target-derived Python model and the existing Rust hash.
