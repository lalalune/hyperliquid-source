# RE-007 #3916 · ReferenceOracle.utl pair encoding on node #115

Worker new24-child-risk-012. Linux x86-64, base
`3ec973d625a1aced38545d4d46000651ed099323`. Static analysis of
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet adds the binding verifier, its compact log, this report and their
checksum manifest. No registry, shared implementation or acceptance changes.

## Question and prior evidence

What elements does the pretty writer actually emit for the reference oracle's
second map? In `src/node115-risk-user-states-pretty/app`, package `recon`,
main.rs lines 25–27 instantiate `book::write_refo` on a null-guarded path.
The path dependency's lib.rs line 686 uses serde_json pretty output on a
serde-derived record. Its `L1Map<String, UtlRow>` is a stand-in. The allocator
selection supplies no field identity.

[The root comparison](../RE-007-i3916-clearinghouse-pretty/) stops at
0x4665020 for this field. [The MessagePack comparison](../RE-001-p15-reference-oracle-writers/)
and [other JSON copies](../RE-008-node115-oracle-tracker-json-writers/)
already give the 32-byte stride. The catalogue marks 0x4665020 as a twin with
unverified destinations and 0x4629a60 as layout-only. This proof connects
those two windows to both real caller fields and follows their pair components
to the formatters. The [earlier user-state analysis](../RE-008-user-state-value-115/)
independently identifies the date-time formatter on another path.

## Observations

* The verifier hashes the child manifest, main and book source. It reuses the
  prior Rust 1.95.0 ThinLTO comparison body and relocation records without
  recompiling. At 0x3670400, 528/600 raw bytes agree, including all 520
  outside the 80 relocation bytes. The log recomputes all unequal offsets.
  The source PC32 key and PLT32 entry call at offsets 143 and 158 correspond
  to the target RIP-relative `utl` and call at 0x367049d.
* The only two .text E8 candidates for 0x4665020 decode on reachable
  paths in the indexed FDEs. Oracle +0x20 and DelayedActionTracker +0x40
  supply RCX with keys `utl` and `ldb` respectively. The entry calls
  0x4713ba0 for the field key, builds the iterator, calls 0x4629a60 at
  0x4665126 and sets the formatter flag on zero return. The reserve path
  calls 0x43bd910 and rejoins at 0x4665058.
* The tag-2 deque path advances by 32 with RDX at key +20. The other
  path calls 0x37c6000. Its node arithmetic independently yields key
  base +8+20*i and value base +228+12*i. Both feed the RAX/RDX spills at
  stack offsets 0x60/0x58. The collector passes the former as 20 bytes
  with 42 bytes of scratch to 0x3ee7590. The nonempty branch clears R8D
  before calling impl-serde to_hex_raw through the ELF relative relocation.
  See `src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/src/serialize.rs`
  lines 13 and 40–59 for prefix, alphabet and leading-zero behavior.
* The second spill goes through references to 0x4592eb0. This installs
  0x46dd720 for core::fmt::write. The successful path calls chrono
  NaiveDate Debug at 0x1628bc0, emits 0x54, then tail-dispatches at +4
  to NaiveTime Debug at 0x162a760. The verifier reads the four relevant
  RELATIVE addends and checks 14 catalogue body hashes and actual .eh_frame
  PC-relative starts and lengths against the FDE index.

## Interpretation and limits

For these two pretty JSON fields the supported pair model is a fixed-width
`0x` plus 40 lowercase hex digits and a quoted naive date-time with a
literal T. This excludes using the harness String and arbitrary struct
serializers as the wire model. Address ownership, timestamp units in other
formats, timezone, original Rust type names and business meaning remain open.
The CFG checks establish selected reachable paths, without exhaustive symbolic
execution or indirect caller enumeration. Helper identities rely on existing
registered comparisons. Coordinator candidate for stronger attribution of
0x4665020 and 0x4629a60 only. Zero new window bytes or gates.

## Evidence

Change types: non-ui

Test results: On the base above, `make doctor` passed. The initial
`make verify` timed out during verify_packets. A longer retry passed
17,404 manifests and 138,007 entries with 11 grandfathered rows.
Packet-only checks below use Python 3, Capstone 5.0.7, pyelftools and the
existing work/index/node-115-fde.tsv. Full integration suite deferred.

Proof of change: The positive comparison runs first. Separate one-bit
changes in copies of the collector call displacement, deque split and
time GOT relocation addend must each fail at the named instruction
without relying on digest rejection.

Runtime logs: [offline.log](offline.log). Replay from the repository root.

```sh
set -eo pipefail
P=research/work-items/RE-007-node115-new24-child-risk-012-proof
python3 "$P/verify.py" | cmp - "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
