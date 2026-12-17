# RE-012 #3927 · Which roots reach non-validator startup during join?

Component `node-runtime`, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test baseline c11e06ce6e7d960305f5fbcb99dfb28c61a6df70. Static ELF VAs in hex.
The [status round](../RE-012-node115-local-status-round/) established the
decision predicates and [startup roots](../RE-012-node115-gossip-startup-roots/)
established the selector. This traces the intervening result and caller.

## Evidence

[Selected instructions](edges.txt) from the FDE ranges starting at
2adce40, 2b41b70, 3d6dc40, 2af45f0 and 5644fd0. Text file offsets are
VA minus 1000. The table is in rodata at file offset 604a1c.

The unpublished f749e94e90d2a7452fb94599d621e4675d14fa91 described
the dispatch correctly but implemented and tested its reverse. Its early
return also lost the no-query local case. The new trace follows the tag
from each decision to the output, then decodes the caller's signed offsets.

* H = 1 << 63. At 2adce64..88 RBP seeds stack+1f0 with H before poll
  dispatch. The only direct writes found in the producer FDE after this
  store are the stale length and the queried-local increment.
* Upgrade (457b20 at 2add5d6) preserves H. The branches at 2add66a/673
  reach 2add8a0, while 2add691/697 target 2add8ad/c0. All reload at
  2add8c4. Queried local (60595b at 2ade200) increments the slot at
  2ade2a8 before the same reload.
* No-query local reaches 2addddd on deadline equality or via 2addf8a.
  It loads H directly into R14 at 2addded, references 60595b at 2adde6b,
  increments R14 at 2addf79 and jumps past the reload to 2add8cc.
  All three paths write (R14, state[+90], R14) through the saved output
  pointer. The trace enumerates both outcomes of cleanup branches with
  normally returning calls and preserved callee-saved registers. Counts
  are syntactic paths, with no claim that every combination is feasible.
* Both stale branches converge at 2add6a8. At 2add838 the original
  +a8 length and +a0 pointer supply a four-byte-per-element memcpy
  through 64df508. Zero uses pointer 1. The length replaces stack+1f0
  before 2ac3a80. Thus the output is (length, copy, length), preserving
  every address even when replies are missing or deduplicated.
* 2b41c63 receives the triple at stack+70. H+4 suspends. After cleanup
  2b41df1 selects index 2 for nonnegative words and word XOR H otherwise.
  H+1 goes to 2b421f4, which uses the returned state +b9a and +d88
  to invoke the same collector 3d6dc40 as 2ade34e. Its empty result
  is (0,1,0). Nonnegative lengths go directly to 2b421eb with the copy.
  H goes to 2b41e22 then 2b42707, skipping this startup call.
* 2b423ed moves the chosen triple to frame +50, the child base at
  2b42429. State zero (child +1102) selects 2af4621 via 604308.
  The triple moves through child +28 to stack+a60 in rdx at 2af46b4.
  Slot 64e74d0 resolves to 5644fd0. Neither vector has first word H,
  so NEG/JNO bypasses file selection even for zero.

## Implementation and checks

`GossipStartup::resolve_join` in `src/node-runtime/src/gossip_config/startup.rs`
projects these ready decisions through the existing retry and fixed-root
logic. None means skip startup. Validator enumeration is caller supplied.
The resolver returns the existing validation error for empty roots before
any fatal adapter. No integrated join, native execution, ABI identity,
byte comparison, masks or gate claimed. The separate H+3 arm (2add160..175 to
2b421e6 via dispatch) restores absent roots. Its entry conditions remain
to be traced before extending this prepared-checkpoint API.

From repository root after `make index fde-index`:

```bash
p=research/work-items/RE-012-node115-gossip-join-roots
set -o pipefail
python3 "$p/trace.py" | diff - "$p/edges.txt"
python3 -O "$p/trace.py" | diff - "$p/edges.txt"
b=artifacts/node/115/hl-node
readelf -Wr "$b" | grep -E '^0+64(df508|e74d0)'
objdump -s --start-address=0x604308 --stop-address=0x604318 "$b"
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test gossip_startup --test local_status_round -- --skip raw_loopback_status --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline excerpts](validation.txt) retain the same new tests throughout.
In a disposable checkout substitute only
`src/node-runtime/src/gossip_config/startup.rs` from the baseline and
then f749e94e9 with `git show REV:PATH > PATH` before testing the corrected
file. Base lacks the method. The old implementation fails both join tests
and the correction passes 7 startup and 9 status tests, excluding loopback.
The trace rejects each reversed tag and all 128 single-bit table changes.
