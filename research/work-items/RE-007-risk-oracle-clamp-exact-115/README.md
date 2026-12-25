# RE-007 #3916 · Oracle mark clamp and alert routing, whole extent

- Component: `risk`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: which source gives the clamp pass at ELF VA `0x38ba5d0` its complete
  2,964-byte extent? Earlier probes stopped at an
  [extent mismatch](../RE-007-risk-oracle-clamp/) and at
  [2,982 bytes](../RE-007-risk-oracle-115/).
- Result: one complete FDE, `0x38ba5d0..0x38bb164`, **2,768/2,768 bytes equal
  outside 49 four-byte relocation fields**, 2,778/2,964 raw. FDE range, call
  frame program, CIE, personality and exception table are equal. It replaces the
  extent-mismatch row. No component gate changes.

## Observations

[RE-007-risk-oracle-115](../RE-007-risk-oracle-115/) describes the behavior and
its inputs. The bytes settle these further points.

* An excluded key and an unchanged price reach the same timer removal. The
  value that decides it carries the two price references, the cap and the new price.
* The timer step has four outcomes: skip, muted, write, report. Skip and muted
  leave the row alone; report logs first and then writes.
* In mode 2 the assets 125 and 135 never report. The other modes test only the
  threshold, and a reported row sets the alert for values above 10^13 or absent.
* The Locations are `l1/src/clearinghouse/oracle/oracle.rs:272:55`,
  `l1/src/perp_meta.rs:163:38` and `287:28`.

## Implementation

[main.rs](main.rs) is the pass, [support/lib.rs](support/lib.rs) the two-form
map and the number helpers, and [heap.rs](heap.rs) declares the allocator entry
points. Chrono 0.4.38 is the vendored copy.

Build devices, not claims about the original source: `#[inline(never)]` on the map
operations and the alert, the lookups through `iter_mut`, the copied key in
`find(&{ key })`, and the order of the tests in `Timer::due`. Type, field and
function names are descriptive.

## Comparison

[verify.py](verify.py) makes two clean builds with plain rustc 1.95.0 (ThinLTO,
16 codegen units; the link is skipped) and checks the whole symbol against the whole
FDE. Each field needs its kind, addend, built referent and node destination.
Literals, the scale table and the format template are compared by content; the
called functions must start an FDE or be the named import. `tools/unwind_compare_115.py`
compares the unwind record.

[replay.rs](replay.rs) runs the source on the 258 vectors that the earlier packet
derived from the target, with prices, timers, messages, panics and alerts. Every
one-byte change outside the fields and every removed or changed field is rejected.
The captured node is not executed.

## Reproduce

Python 3.12.3, pyelftools, rustc 1.95.0 (59807616e, LLVM 22.1.2), from the
repository root:

```sh
p=research/work-items/RE-007-risk-oracle-clamp-exact-115
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B -m unittest tests.test_risk_i3916_oracle_clamp_exact_115
```

## Limitations

The called map operations, the iterator, the alert and the formatting functions are
separate functions; only their edges are checked here, and the local bodies are
stand-ins. The Location paths and lines of the build differ from the node's and
are read from the node. The original Cargo graph and linked placement stay open.
