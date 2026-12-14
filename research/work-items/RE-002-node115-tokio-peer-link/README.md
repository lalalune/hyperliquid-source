# RE-002 · Repeated Tokio relocations and task families

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reconstruction from archived compiler objects. No node execution.

## Result

All 90 complete FDEs match, 17,495 bytes without masks. The
[log](offline.log) identifies every interval, the [linked code](linked-code.bin)
packs them in address order and the [comparison](linked-comparison.json)
keeps compiler identities, input pointers, predicted operands and controls.

| Scope | FDEs | Unlinked equal bytes | Linked equal bytes |
| --- | ---: | ---: | ---: |
| Registered | 82 | 14,491 | 16,143 |
| Additional | 8 | 1,221 | 1,352 |

The new intervals comprise seven Tokio-specific core drop methods and
one multi-thread task binding. The existing entries cover scheduler,
task, signal, semaphore, runtime and I/O helpers. Compiler names and
crate versions identify the replay candidate. Original source names,
erased types, helper implementations and package versions remain open.

## Evidence and inference

1. Use the archived unlinked bytes and ELF relocation records from
   [Wave 17](../RE-002-node115-concrete-crates-wave17-census/),
   [Wave 20 dependencies](../RE-002-node115-wave20-vendored-deps-census/),
   [Wave 20 core](../RE-001-node115-wave20-unattributed-a-census/),
   [runtime](../RE-002-node115-rust-tls-runtime-census/) and
   [Z-forks](../RE-002-node115-zforks-wave3-byte-matches/).
   All ten files and the earlier ledger are pinned. The new work
   replays placement using these compiler outputs. It does not
   recompile those five Rust censuses or infer missing symbol names.
   Destination symbol fields remain null. Upstream licenses and
   original comparison results are unchanged.
2. Use one registered seed per template to identify every matching
   compiler hash. Require identical relocation layouts. For each
   output exclude the entire measured FDE. Predict each shared
   operand by unanimous destination among its disjoint peers.
   In a two-member group this is one independent copy. The eight
   new candidates were discovered by scanning unregistered FDEs
   for matching sizes and unlinked instruction patterns. Their
   complete images must still pass the same field predictions.
3. The current-thread spawn methods beginning at 0x15e6140 have
   one varying direct call at field 56. The contiguous 17-callee
   range 0x15fc070..0x15fd8b0 has fourteen earlier Cell::new
   identifications. The 282-byte sibling at 0x15e6260 consumes
   one address. Use the fifteen other registered spawn calls to
   eliminate fifteen more. The single survivor is the prediction.
4. Split multi-thread bind_new_task methods by their two caller
   runs. Each has one varying direct call at field 41. The eight
   callers at 0x16e3040 correspond to eight consecutive methods at
   0x16e84a0. The six callers at 0x5aa6ca0 and six disjoint 219-byte
   siblings at 0x5aa7240 correspond to twelve methods at 0x5964d40.
   Seven and eight addresses respectively have earlier OwnedTasks::bind
   names. Test a bijection within each bounded group by excluding
   the measured caller. No claim about the identity of unnamed
   callees or the original linker order follows from these predictions.
5. [Independent verification](verify.py) checks the complete FDEs,
   fully decodes every method with Capstone, rechecks all 471
   field widths and destinations, and recreates each body from
   the pinned compiler input. Shifting each destination by eight
   bytes produces 480 differences. All 378 other task destinations
   fail with 741 differences. One bit flipped at every byte
   position fails equality in all 17,495 trials.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-peer-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-concrete-crates-wave17-census \
      research/work-items/RE-002-node115-wave20-vendored-deps-census \
      research/work-items/RE-001-node115-wave20-unattributed-a-census \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      research/work-items/RE-002-node115-zforks-wave3-byte-matches | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registration proof

Wave 20's fixed packet list rejected the new placements at b9483a4f3
with `registered Wave-20 windows differ from the merge plan`. Its
replay now checks the report, original source and linked hash before
substituting any body. At 6e54a0c4e the collection experiment already
reproduces 20 of the 53 Wave 20 methods here (3,388 bytes). All 20
agree with our predictions and retain the existing entry. The other
33 add 7,387 exact bytes.

The same replay covers 25 [task cells](../RE-002-node115-tokio-cell-link/)
and two [content methods](../RE-002-node115-json-content-link/). Eleven
cells and both content methods have a partial collection result. Keep
that candidate in full so the unlinked, intermediate and final placements
can each be verified against the same FDE. The original 8,489 Wave 20
registrations and 839 exclusions are unchanged.
