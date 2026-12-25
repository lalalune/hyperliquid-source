# RE-007 #3916 · rows in the final-szi diagnostic · nested-risk-086

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base 35e1f98ed210f6f29a098700b47c42a10d8479a0. Static ELF VAs.
This packet adds a verifier, its raw output, this report and a relative manifest.

## Boundary and prior evidence

In src/node115-risk-initial-shortfall, margin/src/shortfall.rs:66 consumes
rows::Positions::iter(). rows/Cargo.toml depends on book. Its PositionIter
adapts the deque and tree iterators to (&u64, &book::Position). The parent
binary is a reconstruction probe. Book's event and summary stand-ins are
outside this comparison. The target diagnostic below is a separate consumer,
not a call from shortfall or evidence that the original used these crate names.

The catalogue has 548/548 raw bytes for node115-w20-sysroot-mono-37c5ba0.
RE-007-i3916-risk-rebuild-shortfall-operands already places the shortfall
iterator via the cross fold. Rechecking RE-007-i3916-risk-initial-shortfall's
898-byte compiler record gives 68 differing bytes exactly in 17 relocation
fields, including the PLT32 field at +358 (addend -4). No masks or placement
edits here. A focused rel32 search for 37c5ba0 yielded 16 candidate sites,
including two in the unregistered 446c200 owner. Only 446f693 is proposed
here, as an iterator consumer and field binding for the coordinator. No new
matched bytes, whole-owner registration, gate or shared source change.

## Observations

* The verifier reads five .eh_frame records and decodes their complete ranges.
  Shortfall's 3bebed5 and 446f693 both call 37c5ba0. The latter takes rbp.
  Backward traversal from its argument setup finds 18 reaching definitions,
  all rsp+7a0, on entry-reachable direct normal edges assuming SysV call
  preservation. Excluding unreachable alignment padding matters here.
* The iterator's 37c5d71 return path computes node+0x2c8+8*i in rax and
  node+64*i in rdx. A null rax ends the caller's scan. Tag 2 instead walks
  two spans, swapping the second pair into the first when exhausted. Both
  callers advance 72 bytes and take value at key+8. Shortfall moves rdx
  into rcx and uses +16 for multiplication and +0 for a dword load.
* At 446f728 both paths save *rax at rsp+a80 and rdx at rsp+a88.
  A zero qword at value+16 or nonzero dword at value+0 returns to dispatch.
  The surviving path builds five formatting arguments. The last two point
  through rsp+360 and rsp+380 to those exact saved slots. The length-coded
  templates at 430b54 and 430b6a name asset and position in that order.
  The position callback 41cac00 supplies 44dbc30, which follows two
  references and pairs r9 = position+16 with the first field name szi
  (rcx, length 3) of Position (rsi, length 8). This independently labels
  the size operand. The fast append copies 24 bytes from rsp+6c0 to
  base+24*len, increments length and resumes dispatch.

## Interpretation and limits

This arm collects a non-zero final szi diagnostic for each qualifying
row. The mode interpretation uses book::Leverage. The exact observed
predicate is mode == 0, narrower than the adapter's mode != 1 over arbitrary
u32 inputs. Valid mode domain, enclosing policy, alternate arm, indirect
formatter implementations, growth, exception paths and runtime output remain
open. This is a static binding, with no new compilation or Rust identity claim.

## Evidence

Change types: non-ui

From repo root with Python 3, Capstone 5.0.7 and pyelftools 0.32:

```sh
p=research/work-items/RE-007-node115-nested-risk-086-proof
python3 "$p/verify.py" > work/n086-replay.log
cmp "$p/offline.log" work/n086-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Baseline make doctor passed. The first make verify timed out during packet
verification. The longer retry passed (39 imports, 16181 manifests, 125876
entries) before adding this packet. Controls replace the asset label, szi
label and inner length in private rodata copies after authentication and
reverse the decoded mode edge in a separate record. All four must fail.
No captured execution, machine-code edits or full-suite claim.
