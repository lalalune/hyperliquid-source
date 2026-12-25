# RE-012 #3911 · node115-write-exit and listener unwind cleanup

Transport, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `00efe93c37332eb1bddaae5e4ee298a6e3a2415a` plus this packet.
MIT analysis. Original artifacts retain their terms.

## Question and ownership

Which part of the release in `src/node115-write-progress/exit` remains
on a cleanup edge from the delay poll, either zero-count helper, or
the common drop? The child depends on node115-write-progress. Its
write_exit projection assumes normal returns. RE-012-node115-part-transport-18-proof
covers those exits. RE-012-node115-tcp-write-polls already owns the
4,755-byte placed window node115-fp-greeting-write-2b7a290 and reports
LSDA equality. RE-002-node115-tokio-tcp-deadline-twins-link already
placed the 119-byte measure destructor (97 raw equal in the catalogue).
This packet adds the cross-function cleanup and state binding only.
No new byte registration or gate credit. No shared edits.

## Evidence

ELF VAs, hex offsets. verify.py reads five actual FDEs and the sender's
PC-relative LSDA, decodes the functions, and checks all 47 call-site
rows against the prior independent Rust build. It recomputes the 478
raw differing offsets against write-timed.rebuilt.hex (before placement)
and checks selected instructions against that section. Only the eight
listed four-byte call fields are allowed to differ there. It verifies
their relocation types, addends and symbol roles from records.json and
decodes destinations from the ELF, including three RELATIVE slots.
See offline.log for hashes, offsets, call bytes and unmasked results.
No fresh Rust section, placement, TLS relaxation or whole-body match
is claimed here.

| Call | Action-zero pad | Remaining cleanup before 0x2b7b492 |
|---|---|---|
| 0x2b7b086 | 0x2b7b455 | 0x2b7b48d calls 0x2a9e950 on frame+168 |
| 0x2b7b10b and 0x2b7b11c | 0x2b7b41d | 0x2b7b427 calls 0x2abc7e0 on frame+178 |
| 0x2b7b129 | 0x2b7b448 | jumps through 0x2b7b45a, neither call |

The first helper tests +0 and decrements through +8 with the same
variant-to-GOT mapping as the inline exit. It tail-jumps on +10 to
the same destination as the other two timer calls. At the join the
word 0200 at frame+2f9 sets +2fa to 2. The call at 0x2b7b4a0 sees
168+192=2fa. Then the byte store through stack+50 sets frame+300
to 2. The call at 0x2b7b4b2 sees e0+220=300. Both entry guards require
3 and take the immediate return instead. Thus these two outer drops
skip their nested release on every listed cleanup path.

The Rust relocation names support interpreting the three levels as
Timeout, lu::measure and lu::transfer and the common drop as Option<Timer>.
These are inferred roles. The verifier walks normal predecessors back
to all explicit overlapping stack writes for the three slots. It uses
four entries per relative dispatch table plus a conservative fifth
edge at 604d0c. Feasibility of each tag is unresolved. Assume stable
frame/stack bases, valid tags, no hidden alias writes and normal
returns from cleanup helpers. This describes unwind metadata and
conditional control flow only. No assertion that any call throws,
no nested unwind analysis or behavior beyond the second guard.
No execution of captured code, networking or runtime equivalence.

## Reproduce from root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, Rust 1.95.0 Linux AMD64.
Only the existing child tests compile project Rust. The proof uses
the existing unplaced section and compiler records directly.

```sh
set -eo pipefail
P=research/work-items/RE-012-node115-new24-child-transport-010-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-write-progress/exit/Cargo.toml --target-dir work/exit-test
python3 "$P/verify.py" | cmp - "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Two child tests pass. The verifier also substitutes two different valid
landing offsets in private copies of the LSDA, preserving row counts.
The poll would skip the decrement and the common drop would re-enter
the entire timeout cleanup. Both fail the path check independently
of artifact hashes or Rust row equality. The manifest covers this
record, the static verifier and its deterministic stdout.
