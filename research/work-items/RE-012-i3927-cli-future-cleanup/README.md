# RE-012 #3927 · What runs after the main CLI future returns?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component node-runtime. Source base `e992f99cc2eb9860aee38629ffe98e6a337a196e`.
The [earlier return trace](../RE-012-node115-cli-poller-zero-return/README.md)
stops at a call to 0x2a9ae10. The [inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
treats it as a private callee. Addresses are ELF VAs, ends exclusive.

## Evidence

The callee at [0x2a9ae10, 0x2a9b4be) is a state-dependent cleanup.
[offline.log](offline.log) records the hash of the 1,710-byte FDE body,
the nine direct calls in [0x2ae1690, 0x2ae27b2), the jump table,
the constant, GOT bindings, exception sites and comparison results.
The call at 0x2ae1d4e uses RSP+0x5aa8. There are also cleanup calls on
exception paths, including 0x2ae2799 just before the caller resumes unwinding.

The unsigned range test at 0x2a9ae19 subtracts 3 from the byte at +0x21a
and compares with 10. Out-of-range states, including the completed state 1
written by the earlier trace, return without changing the frame. Signed
displacements at 0x603404 give these paths. Offsets below are hexadecimal.

| State | Actions before common cleanup |
| --- | --- |
| 3, 4 | Call 0x2abde10 on +220, then clear +209 or +208 respectively |
| 5 | Call 0x2ac25f0 on +2d0, reset +238, release +220 |
| 6, 7, 8 | Three distinct entries call 0x2ac25f0 on +2b8 and reset +220 |
| 9 | Both +2c8 and +2c0 must equal 3 for the shared handle and timer cleanup below. Release +220 either way |
| 10 | Call 0x2ac24f0 on +240, pass the word at +238 to 0x2a9ff60, release +220 |
| 11 | Call 0x2ac24f0 on +278, release +260, pass the word at +258 to 0x2a9ff60, then take the shared tail with 12 |
| 12 | Call 0x2ac25f0 on +220. The shared tail resets +150, conditionally releases +240 and +228 under +206 and +207 respectively, clears both flags, then releases +138 |
| 13 | Call 0x2ac25f0 on +400, reset +348, +2d0 and +238 in that order |

State 9 decrements the count addressed by the word at +258 with a locked
operation. Only the transition to zero invokes the last-owner helper on +258.
A zero tag at +250 selects 0x5ce86d0, otherwise 0x5ce8da0. Both paths
call 0x2abc7e0 on +260 even when a last-owner helper unwinds. Compare
the [timer drop study](../RE-002-node115-tokio-runtime-drops-link/README.md).

A reset stores 32 zero bytes before replacing them with the constant
at 0x457d20, a little-endian one followed by zeros. The model compares
the resulting contents only. Ordinary releases call through 0x64df4a0
with (pointer, capacity, 0) for nonzero capacity. A flagged release
also skips the signed minimum. The normal NEG/JO/JAE test and the
unwind CMP/TEST pair in states 11 and 12 agree on those two exceptions.

The tail clears the overlapping qwords at +210 and +20a, handles +a8
under +205, then clears +205 and the word at +218. It leaves +21a
unchanged. First failures continue through the exception table and
reach 0x63f0a50. A second failure in a protected cleanup reaches the
negative filter and 0x64df4c0 instead.

## Reproduction

From the repository root, Python 3.14.10, Capstone 5.0.7 in x86-64 detail
mode, rustc 1.95.0 (59807616e, LLVM 22.1.2), Linux x86-64.

```sh
p=research/work-items/RE-012-i3927-cli-future-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
objdump -d -Mintel --start-address=0x2a9ae10 --stop-address=0x2a9b4be artifacts/node/115/hl-node
```

[verify.py](verify.py) decodes the authenticated body and follows its
branches and LSDA statically, with synthetic bytes and a separate count.
The trace treats the fixed stack prologue and epilogue as frame setup.
It records opaque calls and injects failures only for child drops.
The failure bits select the first and second such call in execution order.
No captured code runs. Only [cleanup.rs](cleanup.rs) is compiled and
run locally, with `rustc +1.95.0 --edition=2021` and either `-O` or
`-Copt-level=0`. It uses only the standard library.

All 1,744 cases matched on ordered call arguments, final frame prefix,
counter and termination in both builds. That includes 923 returns,
720 resumes and 101 nested failures. Traces visit 332/332 instructions
and inject a failure at all 18 protected call sites. Changing the
state range, optional sentinel, second-failure condition or reset offset
independently breaks the comparison.

## Limits

Future drop glue, capacity, flags, last-owner and timer are inferred roles.
The model has no live pointers. It assumes opaque calls do not change
the sampled prefix or count and that the allocator returns normally.
The 1,024-byte prefix is a fixture boundary, not a type size. A child at
+400 is identified by its address only. Synthetic boundary values do not
imply reachable live states. Internal callee effects, transient writes,
concurrency, full async layout and compiled identity remain unmeasured.
No window or gate claimed. Next compare compiler-generated drop glue
for the eleven suspension points, including the shared landing pads.
