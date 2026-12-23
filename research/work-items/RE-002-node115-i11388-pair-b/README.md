# RE-002 #11388 · Receipt cloning for fee-history rewards

Component `evm-rpc`, reth-rpc-eth-types integration, Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c4db87ea0eec8e557ab3191dcd55b63777366089`. MIT static comparison.
Can one Rust build reproduce the receipt input to the private reward collector
and bind the clone and cleanup calls inside it?

## Reproduce

From the repository root with rustc 1.95.0, Python 3.14.10, Capstone 5.0.7
and the cached MIT bytes 1.11.1 archive pinned by
[the earlier poll harness](../RE-002-i11388-fee-history-drop-inlining/harness/Cargo.lock), run

```sh
p=research/work-items/RE-002-node115-i11388-pair-b
mkdir -p work/i11388-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Verifier](verify.py) checks the crate archive digest, unpacks it under
`work/i11388-pair-b` and compiles from scratch twice. [Raw records](records.json)
include full rustc arguments, source digests, unplaced object and target bytes,
ELF VAs, FDEs, call sites, unwind records and differences. Use `--record`
to regenerate them. One job, one codegen unit, ThinLTO, overflow checks,
linker=true. No linking, captured code execution, network or Cargo resolution.
No registry or gate changes. The coordinator owns repository-wide checks.
PR status unavailable offline.
The shared checkout advanced during analysis. A second overlap check at
`78c6921a92e7a019048e91da591d918cfe9e1784` (1,045 shards) still found
no poll or clone entry. The target digest and unwind comparison code were unchanged.

## Evidence

* Change types: non-ui
* Runtime logs: [Offline validation](validation.log) and [raw comparison](records.json).
* Test results: Both builds agree on all five complete bodies, fields and frame records. All 24 perturbations rejected.
* Proof of change: The [previous clone comparison](../RE-011-i3922-evm-rpc-rebuild-receipt-clone/)
  measured 334 and 357 bytes against 354. The new candidate has the exact
  extent and agrees at 320 of 322 bytes outside the eight RELA fields.
  **Still unmatched.** The base registry and its 1,040 shards have no
  overlap with this body or the poll. The four supporting bodies already
  have comparisons and earn no additional coverage.

Addresses are original ELF VAs with exclusive ends. The relocation at
0x64455a8 selects 0x2a1fd20..0x2a21c6d. All 8,013 bytes decode to 1,508
instructions. At 0x2a20d26 the poll loads the base and count from
+0x380 and +0x388, forms end = base + 40 × count and calls 0x234ae90
at 0x2a20d44. The result at rsp+0x1a8 supplies the receipt range passed
to [the reward collector](../RE-002-i3929-zforks-byte-matches-wave5/)
at 0x2a20e11 → 0x2355610. The nonempty path reads end−16 at 0x2a20e1b.

## Implementation and comparison

[Independent Rust](probe.rs) projects cloned receipts into another type.
The explicit allocation count preserves the capacity on the empty path.
The raw-parts round trip assumes the pinned nonzero-sized Vec implementation
records precisely the requested capacity. [Heap](heap.rs) models allocation
ABI calls in a separate rlib. No allocator implementation is supplied.
Scalar loads at +33, +32, +24 precede the nested clone at 0x234af56.
The log layout groups the topics vector and bytes handle before the address.
Field names, Boolean validity and original Rust types remain inferred.

| ELF VA | Inferred role | Raw equal | Outside RELA | Placed equal |
|---|---|---:|---:|---:|
| 0x234ae90..0x234aff2 | Project receipts | 320/354 | 320/322 | 352/354 |
| 0x23217f0..0x2321a27 | Clone logs | 531/567 | 531/531 | 567/567 |
| 0x2315060..0x2315120 | Drop cloned prefix | 168/192 | 168/168 | 192/192 |
| 0x2310540..0x231062f | Drop log vector | 215/239 | 215/215 | 239/239 |
| 0x2309a30..0x2309a69 | Drop log | 53/57 | 53/53 | 57/57 |

Zero raw-equal, four relocation-qualified supporting frames, one unmatched.
Only signed four-byte PLT32 (4) and GOTPCREL (9) fields are excluded.
Each field records offset, type, addend, symbol and binding. Placement uses
binding − 4 − field VA. No relaxation or instruction mask. The verifier checks
the target displacement, relative slots, memcpy import and resume PLT.
The clone's five LSDA rows include the nested call's pad at 0x234afd2,
then the prefix drop at 0x234afdf with panic pad at 0x234afec.
CIE personality and LSDA references use the repository unwind comparator.

At 0x234af81 and 0x234af85 the target adds 40 to r14 then r12.
The build adds 40 to r12 then r14. Only offsets 0xf3 and 0xf7 differ
after placement. The adds update disjoint registers. The reload at
0x234af89 ignores arithmetic flags and the compare at 0x234af8e replaces
them before the loop branch. This supports the same normal iteration step.
Both differences count. The verifier rejects truncation, first-byte change,
missing relocation and shifted binding per body plus changes to the field
offset, increment register, stride and loop successor in the clone.

## Results and limitations

The poll itself has no new compiled comparison. This narrows its reward
input gap. Dynamic bytes callbacks, allocator and unwind runtime behavior,
the original build settings, fork source, integrated link and whole ELF
remain open. Next test whether compiling the projection directly inside
the poll's caller crate reproduces the increment order without changing
the four matched descendants.
