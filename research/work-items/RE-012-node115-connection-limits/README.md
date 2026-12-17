# RE-012 — How does connection admission count peers and ABCI state requests?

Component `node-runtime`, Linux x86-64 node #115. Input
`artifacts/node/115/hl-node` (105,896,032 bytes) SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
All VAs are linked hexadecimal addresses and ends are exclusive.

## Evidence

Change types: non-ui

Proof of change: the previous connection registry could admit an unbounded
number of distinct verified IPs. The [registry](../../../src/node-runtime/src/connections.rs)
now counts active nonreserved peers, observes the effective file limit,
and implements the three reason codes. The [counter](../../../src/node-runtime/src/gossip_rpc.rs)
shares the IP exemption and charge operation with gossip RPC and uses
independent state for the ABCI stream. The [tests](../../../src/node-runtime/tests/connection_limits.rs)
exercise both clip boundaries, reservation changes without reconnecting,
eviction, invalid eligibility, ordering, private address boundaries, reset,
time rollback and all three strings. Raw deserialized values remain intact.

Test results and runtime logs: [validation.txt](validation.txt) contains the
compiler output hashes, exact commands, 42 runtime tests and 18 selected
hl-node tests, including 10 offline end-to-end cases. [records.json](records.json)
retains the 11 surrounding FDE hashes, file offsets, 25 resolved operands,
32 instruction checks, raw excerpts, unsigned boundary results, three
reason strings and raw comparison. Work was limited to the selected
paths. The original binary was parsed only. The rebuilt programs used
local fixtures and loopback. No chain action, external connection, key,
hosted CI or container result is involved.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.14.10, GNU objdump 2.47.
Run from the repository root with two empty build directories.

```bash
set -eu
p=research/work-items/RE-012-node115-connection-limits
d=work/runtime-gossip-115
make doctor
make verify
for n in 1 2; do
  CARGO_TARGET_DIR="$PWD/$d/admission-build$n" CARGO_PROFILE_RELEASE_PANIC=abort \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path src/node-runtime/Cargo.toml --lib -- --emit=obj
done
python3 -B "$p/verify.py" "$d"/admission-build{1,2}/release/deps/node_runtime-*.o
objdump -d -Mintel --start-address=0x5a628d0 --stop-address=0x5a630f2 artifacts/node/115/hl-node
export CARGO_TARGET_DIR="$PWD/$d/target" TMPDIR=/dev/shm
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
make reproduce
make catalogue-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and interpretation

Both 2acd967 and 2ad1880 invoke slot 64e7318, which resolves to
5a628d0..5a630f2. The two callers compare AL to 3 and branch to
rejection handling on inequality. They index the same RELATIVE
pointers at 644b090 and lengths at 606f30. An independent contiguous
copy of the labels begins at 93ac73.

| AL | Text | Observed condition |
| ---: | --- | --- |
| 0 | max peers reached | Count at or above the clipped limit and IP absent from reservations |
| 1 | not validator or sentry | Restricted path failed entitlement before reading capacity |
| 2 | abci state request rate limited | Requested state and the counter exceeded its budget |
| 3 | | Continue |

The early branch can bypass role checks. The named firewall and sentry
operations at 5a62990, 5a629da and 5a62a7b bind the restricted branch.
At 5a62b6f the first byte of the selected config is tested before
reading the word at +8. The six-field layout agrees with Debug at
5656a20 and the [file visitors](../RE-012-node115-gossip-config-decoder/).
Absence takes 5a62c23, storing 8. Otherwise unsigned CMOVAE keeps
the input from 9 up and CMOVB retains the result below 100. The
clipping diagnostic at 439f68 uses the Location at 64b8630, which
resolves to `node/src/connections.rs:500:13`. The initial hypothesis
that this Location was in gossip_config.rs failed the static check.

The count call at 5a62cd8 receives config+28. In 4fabf60..4fac30f,
each peer address at 4fac0f1 is compared to B-tree keys in IPv4
octet order. Equality jumps back to the iterator at 4fac167. The
exhausted search at 4fac193 increments the saturating count instead.
The no-reservation path counts every row. At 5a62ce2 equality with
the effective limit enters a second lookup, this time for the incoming
peer. Membership sets AL to 3 at 5a62e40. A miss clears it at 5a62e49.
The next branch skips charging unless the result was 3 and the request
flag was set.

The constructors at 2ad5980 and 2ad6560 store overlapping immediates
forming `abci_stream`. Both pass 600 seconds to 4784130, then overwrite
the callback at +168 with 2a92c20. The counter object is installed in
the second word of the connection state at 2ad5c67 and 2ad6847.
The bucket stores period 600,000 milliseconds and initial quotient
757b12c00 divided by that period. The charge at 5a62fcf calls 59db3a0
with amount 1 and budget 1, after the bucket check. That helper consults
its predicate first and clears EAX when the total is at most the
budget. XOR with 3 maps an excess to 2. See the [60-second RPC
comparison](../RE-012-node115-gossip-rpc-dispatch/) for the shared
charge operation.

## Comparison and limits

In both integrated release objects a PC32 LEA at operand offset 134 of
ConnectionRegistry::new selects the complete 52-byte callback. The
[compiler body](rebuilt.hex) equals the complete FDE 2a92c20..2a92c54
with no masks or relocations. All 52 one-byte mutations are rejected.
This is a second native instance of the same code at 5a39840. The
compiled source body is shared. The 1,534-byte rebuilt admission
function differs from the 2,082-byte target. Caller, B-tree, native
locking, counter helper, clock, logging, and whole-ELF identity are open.

The registry takes a validated config snapshot. The caller resolves
role eligibility and supplies UTC milliseconds for ABCI state requests.
The ordinary verified connection path has no state request. Policy
updates do not kick current peers. The local discovery table remains
a separate candidate set. The native async listener and firewall refresh
are outside this result. No full gate is requested. The next question
is how the two callers set the request flag and refresh eligible roles.

## Listener follow-up

The [listener packet](../RE-012-node115-gossip-listener-policy/) follows
the chain from the CLI into the admission state and identifies how the
role and per-IP checks combine. The updated caller takes typed policy
snapshots. Its 1,535-byte comparison still fails the full 2,082-byte
extent. The earlier 1,534-byte result is retained above. The predicate
operand, size, digest and raw match are unchanged.

## Override polling follow-up

With the [file tracker](../RE-012-node115-gossip-override-cadence/)
installed, both release objects select the same raw 52-byte callback at
operand 148 of the 220-byte constructor. The caller now has 1,855 bytes
and still differs from the 2,082-byte FDE. The earlier sizes above refer
to the two previous implementation states.

## Record correction

On main b120053efb the verifier stopped at `stale records.json`. The
records pinned three sizes of the reconstruction: constructor operand
148, constructor 220 bytes and admission check 1,855 bytes. Two builds
of b120053efb give 238, 330 and 1,775. Two builds of 4c7628a4f0, the
parent of a54ef8aa04, give 238, 330 and 1,759. In all four builds the
52-byte callback stays raw-equal to 2a92c20..2a92c54, and
[rebuilt.hex](rebuilt.hex) is unchanged.

The three sizes describe the Rust source as it changes, not #115. Both
builds must still agree on them, and the verifier prints them with the
2,082-byte target FDE. records.json now pins only the hash-free callback
name and digest, the constructor's `lea rax, [rip+disp32]` field
(R_X86_64_PC32, addend -4) and the 600,000 ms window. The previous
verifier rejects both pairs of builds. The new one accepts both pairs
without rewriting any file. See [validation.txt](validation.txt).
