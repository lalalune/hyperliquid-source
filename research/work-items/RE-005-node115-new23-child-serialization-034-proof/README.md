# RE-005 #3907 limited request cleanup on Linux x86-64 node #115

Worker new23-child-serialization-034, tested base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only this note, verify.py, offline.log and their relative manifest are added.

## Question and evidence

Which operations can unwind through the saved limited decode result, and which
payload fields does that cleanup inspect? RE-005-node115-part-serialization-19-proof
establishes three limited call sites and the optional physical byte count.
RE-012-node115-timed-decode explicitly excludes unwind tables.
RE-012-node115-transport-limited-decode identifies the destructor shape.
The new binding joins the actual timed caller LSDA to the saved result and
the concrete child result classes. The seed catalogue has no address seeds.

The registered node115-transport-p01-timed-5860970 body has 41 raw differences
in 282 bytes against the retained timed build. The log prints the built and
linked hex for each of 13 four-byte relocation fields from that packet's
records, including +264 (cleanup) and +272 (resume). No differences occur
outside those 52 bytes. No new machine code or relocation edits are included.
The caller's FDE at 0x1384008 uses the zPLR CIE and a signed PC-relative
LSDA pointer at +17 to 0x3d41d4. The verifier reads the header and call-site
table only. It decodes nine indexed FDE bodies and checks local direct jump
boundaries. The reader edges use ELF RELATIVE addends where indirect.

## Observations

* At 0x58609bc the caller passes rsp+72 to 0x4e4a1e0. Each of its three
  0x5aac6a0 calls checks tag 18 and writes 18 or forwards the error byte.
  The timed caller copies only the first 32 bytes to rsp before the second
  clock call. The count flag and physical count at offsets 32 and 40 stay
  outside that snapshot.
* The first clock and limited call have pad zero. The half-open interval
  [100,255) relative to 0x5860970 covers the second clock, subtraction and
  conditional indirect call through 0x64df9f0. All three select cleanup
  0x5860a71 with action zero. An initial contiguous-table assumption failed.
  The five uncovered bytes [255,260) are a jump and the pad's first move.
* The pad saves rax, passes rsp to 0x57d7770, then passes the saved value
  to 0x63f0a50 (_Unwind_Resume@plt). The cleanup call itself has a distinct
  landing address 0x5860a84 and action 1. No action-chain interpretation.
* The reader writes and request-specific invalid index store give tags
  0, 2, 3, 5 and 18 using the existing RE-005-node115-gossip-rpc-request
  reader relation. Each reaches ret at 0x57d777d after reading only the
  tag. Generic comparison controls 15 and 17 leave that path at distinct
  payload blocks. Neither is assigned to a wire input here.

## Inference and limits

For these results, unwinding from a protected post-decode call needs no
payload disposal by this helper, even on rejection. This assumes normal
decoder return, SysV register preservation, valid noninterfering storage
and the recorded slot bindings. Table coverage does not establish that a
call throws. The reader write census uses prior jump-table and propagation
analysis, without claiming a new exhaustive indirect CFG. The Rust child
depends on node115-gossip-rpc-request via path .. and tests logical outcomes.
Its ABI is independent of these target layouts. No production Cargo edge,
new implementation window, gate, runtime or whole-function equivalence claim.
Coordinator candidate is the LSDA binding on the existing timed row only.

## Offline replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0.
The verifier invokes cargo +1.95.0 test -j2 --offline --locked --manifest-path
src/node115-gossip-rpc-request/limited/Cargo.toml --all-targets and checks
both integration tests, including truncated input and 190 frozen cases.
It rejects separate in-memory corruptions of the actual landing offset
and action while retaining valid instruction boundaries. Only stdout is logged.

```sh
set -e
p=research/work-items/RE-005-node115-new23-child-serialization-034-proof
python3 "$p/verify.py" > work/034-replay.log
cmp "$p/offline.log" work/034-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify failed in verify_packets.py on an unrelated
digest mismatch for src/node115-frame-stream/src/lib.rs at the tested base.
Before Boat's refresh, f9da05f51bbdb6ffc24375b003743eac78660f8a failed on
src/node115-agent-erase-state/nonce.rs. Neither source was edited.
