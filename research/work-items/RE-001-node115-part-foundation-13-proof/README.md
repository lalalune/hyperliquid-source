# RE-001 #3906 · Foundation 13 · heartbeat age from producer timestamps

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `62fe650d5511418f728c99268d5384e4e148f543` plus this packet and
`src/node115-time-producer/heartbeat_clock.rs`. MIT, independently authored.

## Evidence

Change types: non-ui

Proof of change: Can two successful clock readings drive the heartbeat row
decision without supplying a floating age? Previously lib.rs produced DateTime,
probe.rs exposed calendar/clock fields via stdio, and heartbeat.rs took age as
input. The new no_std library composes the real producer, RE-014 packed-date
difference and RE-008 classifier. The existing Cargo package has no dependencies.
An initial in-place heartbeat.rs extension passed four tests but failed make
verify on its pinned manifest digest. That edit was reverted. The new library
builds separately with explicit rustc --extern links in verify.py. Cargo clients
still use the original API. No other packet or lockfile changed.

Test results: [tests.txt](tests.txt) records 4 producer and 3 difference tests
passing. [offline.txt](offline.txt) records 701 exact binary64 age and tag
comparisons including reversed times, subsecond borrow, year change, February
2000 and 2100, and five checks with an invalid packed date on either side.
The verifier builds only local Rust and uses Unix seconds and nanos directly
for the independent oracle. Integer subtraction precedes separate conversions
using the divisor and threshold read from the ELF. Changing the comparison to
inclusive changes 19 answers. Converting total nanos to binary64 before dividing
changes 7. A mutated caller byte at 0x5a304de changes JA to JAE and is rejected
by the branch check independently of the file hash.

Runtime logs: [offline.txt](offline.txt) includes tool versions, source digests,
linked ELF VAs, raw bytes and decoded xrefs. Reproduce from the checkout root.

```sh
P=research/work-items/RE-001-node115-part-foundation-13-proof
make doctor
make verify
for crate in time-producer packed-date-difference; do
  cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-$crate/Cargo.toml --target-dir work/f13target
done
python3 -B "$P/verify.py" >work/f13replay
diff -u "$P/offline.txt" work/f13replay
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Observations

The #115 seed list is empty. The verifier checks the indexed FDEs against
.eh_frame CIE encoding and PC-relative ranges, partitions both complete bodies
and checks 33 direct branches against instruction boundaries. No masks.
[Prior caller](../RE-001-node115-foundation-latency-status/README.md) and
[provider](../RE-014-packed-date-difference-115/README.md) evidence already
covers these addresses. The catalogue registers both. No new byte credit.

At 0x5a303b4 JBE enters 0x5a30450. An above-limit value with zero flag
instead reaches tag 2 at 0x5a3058b. The age arm passes twelve bytes from
r15 then twelve from r12+88 to the call at 0x5a3047d. Its RIP slot 0x64e0fc0
has one .rela.dyn RELATIVE writer to 0x162a290. The provider reads date,
seconds and nanos at offsets 0, 4, 8. Its negative remainder correction
adds a billion in EDX and reduces whole seconds in RAX. The caller rebalances
negative fractional durations, divides signed nanos by 1e9, adds whole seconds,
takes a maximum with zero and maps positive infinity to zero. JA at 0x5a304dd
selects tag 1 with the double at +32 above 180.0, else tag 3.

## Interpretation and limits

Current time minus row time follows the argument order and subtraction.
For normalized producer readings a negative whole component always yields
zero after clamping, and infinity is unreachable. A zero-age classifier call
isolates the paths reaching the age arm via Skip. Only those paths consult
the packed difference. None models the provider's zero-cycle failure boundary,
without asserting a native return or malformed timestamps in real use.
The comparison challenges the prior model with independent inputs and static
instructions. No captured code ran. No original ABI, compiler identity,
map lookup, file reporting, live clock, leap-second input, gate or whole-node
claim. A next step is to trace the timestamp source in the query's outer caller.
