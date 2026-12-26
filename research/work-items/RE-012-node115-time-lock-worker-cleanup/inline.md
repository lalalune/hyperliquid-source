# RE-012 #3927 · Inline release of the worker’s two owned buffers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e558ef9e57044b574eaedf34351c5647cdc0fb97. Node-runtime.
All addresses are ELF virtual addresses, ends exclusive. Static only.

The [post-save trace](../RE-012-node115-nonvalidator-mode2-startup-route/alerter-inputs/post-save-scan/trace.py)
already identifies the branch at 0x5a3641a. The [xref inventory](../RE-012-i3927-pair23-B-runtime-xrefs/calls.tsv)
records calls through the guard slot. The question left by the
[paired drop](README.md) concerns ownership across those calls.

## Observations

Both arms in the worker at 0x5a35f50 use RSP+0x160 as the pair base,
matching the pointer passed to 0x5a51980 at 0x5a39610. Each guard
receives the pointer and length from +8 and +16 within its 24-byte
triple. A tag of 1 at RSP+0x2c0 selects a virtual drop via the first
entry loaded through the word at RSP+0x2c8.

| Branch | Guard calls in order | Normal allocation releases | First and second LSDA pads |
|---|---|---|---|
| Fallthrough | 0x5a36461, 0x5a364be | 0x5a36490, 0x5a364e8 | 0x5a392b5, 0x5a391ee |
| Taken | 0x5a37f93, 0x5a37ff8 | 0x5a37fc2, 0x5a38026 | 0x5a38fe4, 0x5a38fc8 |

* Both variants pass pointer, capacity and zero to the allocator
  when capacity is nonzero. The second pointer is at RSP+0x180.
  The second capacity at RSP+0x178 is tested twice. Signed minimum
  skips the entire second guard. Zero still visits that guard and
  skips just the allocation release. The outlined code detects the
  sentinel by overflow of negation. Both inline sites compare against
  R12 loaded at 0x5a3640d. At 0x5a37fcf a MOV changes R12 between
  CMP and JE while preserving the flags.
* The call at 0x5a37fc2 uses RBX. Its load at 0x5a363dd reads
  0x64df4a0, the same slot used by the other three releases and
  the outlined tail jump. It resolves to 0x635de30. The check
  assumes SysV callee preservation along the identified paths.
* Each protected range spans both the guard call and its result
  drop. The first pad conditionally frees the first allocation,
  then calls 0x5a515f0 on RSP+0x178. Each such nested call has a
  negative filter leading to a call through 0x64df4c0. The second
  pad frees just the second allocation if nonzero and resumes
  unwinding. The taken arm goes through 0x5a38fc8 to 0x5a39047.
  [inline.log](inline.log) includes raw slices of the selected landing pads.

## Inference and limits

These sites support the [Pending model](worker.rs) on normal and
unwinding exits. The layout alone cannot distinguish String from
PathBuf or identify the actual virtual methods. No claim about the
guard's external behavior, other worker calls or full function identity.
No new comparison credit. The verifier reuses the two archived Rust
objects and places their existing bindings, then checks the inline
blocks against the same layout. It does not execute either program. Next bind the result drop vtables for these guards.

## Reproduce

From the repository root on macOS arm64 with Python 3.14.5 and Capstone 5.0.7 in x86-64 detail mode. Tests include
eleven isolated byte changes after the digest check plus redirection
of one parsed landing pad to the other guard's cleanup.

```sh
p=research/work-items/RE-012-node115-time-lock-worker-cleanup
python3 -B "$p/inline.py" | diff -u "$p/inline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_worker_inline_release_115.py
python3 -B -O -m unittest discover -s tests -p test_worker_inline_release_115.py
```
