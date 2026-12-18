# RE-010 #3924 · HIP3 two-key collection at 0x22bbd20 and 0x5348180

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 42d8fe8248. Static ELF virtual addresses. Action dispatch
callers, foundation rust-alloc specialization per the
[set ownership decision](../RE-010-node115-action-dispatch-owner-corrections/README.md).

## Evidence

The [dispatch scope](../RE-010-node115-action-dispatch-scope/scope.tsv)
points to the central HIP3 selection path and a second specialization
shared by its timed and recording copies. Which iterator reaches those
callees and how much does the code establish about its size?

| Caller FDE, end exclusive | Lookup | Set call |
| --- | --- | --- |
| 0x2947ff0..0x29486f9 | 0x2948091 | 0x29480e2 |
| 0x52564e0..0x5256bcf | 0x5256581 | 0x52565d2 |
| 0x5256bd0..0x52572bf | 0x5256c71 | 0x5256cc2 |

At +0xa1 each calls through 0x64e6c48 to 0x434fae0. On tag 0x1a2
the path copies 16 bytes from rsp+8 to rsp+0x10, writes the live
range 0..2 at rsp and rsp+8, writes 6 at rsp+0x20 and a byte from
r14+0x6d at rsp+0x28. The call at +0xf2 passes rsp in RSI and
rbx+8 in RDI. The return tag is 0x1a2. This supports a lookup
result and a flag key. The exact source types remain inferred.

The central FDE 0x22bbd20..0x22bbe7e calls memcpy at +0xa1.
Its small sort at 0x26c9eb0 receives offset one in EDX and a
comparator pointer in RCX. Bulk construction calls 0x243c400 at
+0xe0. Both sort call regions (+256..277 and +301..318 in decimal)
land at +325 on unwind.

The shared FDE 0x5348180..0x53482c1 reads the difference of the
first two words, checks a 16-byte element allocation against overflow
and 0x7ffffffffffffff8, and copies from RSI+16+16*start at +0xae.
The generic zero-length path sets the empty tree. One element skips
sorting. Counts 2..20 call 0x53e8770 and the larger path calls through
0x64e4e10. All three observed callers have count two. The four cursor
words at rsp+0x18 are base, current, capacity and end. The direct
call at +0xd9 goes to 0x51d15f0.

## Implementation and comparison

[census.py](census.py) reuses the MIT [asset key probe](../RE-010-node115-asset-key-try-fold/keys.rs).
It moves the two enums into a shared-generics rlib with a sort, and
takes the address of BTreeSet::<Key>::from_iter specialized on
std::array::IntoIter<Key, 2>. With only this specialization in main,
two codegen units reproduce the central form. Keeping the probe's
other selectors and using six units folds the small-sort arguments
for the shared form. Both use an inline threshold of 145. Original build settings remain
unknown. No new dependencies. Two fresh compiles agree on the unplaced
symbols, relocations and unwind. [bodies.bin](bodies.bin) holds both
symbols in address order. [census.json](census.json) retains all three caller excerpts,
target body, all fields and bindings, frames and alternate builds.

Of two distinct bodies, zero raw-identical, two relocation-qualified,
zero unmatched. The central instance agrees on 316/350 raw bytes and
314/314 outside fields. The shared instance agrees on 286/321 raw
bytes and 285/285 outside fields. Each has six GOTPCREL and three
PLT32 fields. Every field has width four and addend
-4. Calls include both error paths, allocation, memcpy via GLOB_DAT
at 0x64df508 (GLIBC_2.14), bulk construction, both sorts, free and
unwind resume. No jump table or vtable in either body. CFA, normalized
CIE, personality and LSDA agree. The shared cleanup site covers +273..290
(decimal, end exclusive) and lands at +292.

A one-element array builds to 209 and 204 bytes respectively.
A three-element array gives **the same code, fields and frame** as
two in each configuration. Only the two live
elements are established. No extra window for any caller or the
alternative specialization. A bit flip at every byte of both bodies
and each 91-byte caller excerpt fails, as do length errors of ±1.

## Reproduce

Linux x86-64 with rustc 1.95.0, LLVM 22.1.2, GNU readelf, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. The script uses the
locked offline jemallocator harness, RUSTC_BOOTSTRAP for the types
crate, overflow checks and ThinLTO. From the repository root run

```sh
p=research/work-items/RE-010-node115-hip3-key-pair
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_token_selectors_115 tests.test_action_dispatch_selection_collectors_115 tests.test_action_dispatch_asset_key_try_fold_115 tests.test_bridge_i3917_selection_sets_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --write to regenerate. See [offline.log](offline.log). No captured
executable or probe runs. The callee implementations, dynamic linker,
three full callers and integrated action semantics remain outside this
comparison. No gate change. Next establish how the two
error paths at 0x2948467 and 0x525693f propagate the lookup result
without constructing the pair.
