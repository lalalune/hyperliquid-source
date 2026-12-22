# RE-001 #3929 · Startup parser result to executor

Node-runtime, Linux x86-64 #115. Static analysis of artifacts/node/115/hl-node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base `bf0aa906413e5f939677e90712503e713629347f`. Independent MIT Rust and Python.

## Question and prior work

Can the configuration call return a selected-command failure through the same
diagnostic join as the parser? Which bytes and calls survive the handoff?

[Executor calls](../RE-012-node115-cli-execution-dispatch/README.md),
[worker shapes](../RE-005-node115-chain-origin-writers/README.md),
[config layout](../RE-012-cli-config-115/CONTRACT.md) and
[empty help](../RE-012-node115-cli-empty-help/README.md) already identify
individual calls, markers and a kind-12 example. This packet composes the
worker stores through both executor copies into the kind test and checks
the competing incoming edge against the extractor's normal return. It adds
a Rust callback boundary with a byte-for-byte differential replay including
the full 120-byte command prefix installed on the parent.

The supplied lalalune #3929 acceptance issue remains valid at the base.
docs/PROGRESS.md reports 70/92 and src/hl-node/README.md describes an offline
node with no live peers. The older audit's byte counts were not revalidated.
The seed catalogue has no inferred addresses.

## Observations

All addresses are linked ELF VAs in hex. See [offline.log](offline.log) for
FDE intervals, encoded control instructions and RELATIVE call resolutions.
The callback 2cd8370 calls 2ae1690 which calls 2ae41e0. Resume table 6040e4
entry zero selects 2ae420b. On the initialization fallthrough with allocation
success, 2ae42dc, 2ae42f5 and 2ae430b call the app constructor, builder and
parser wrapper. The wrapper forwards the output pointer to 165dfb0.

* After 165e26b calls 1630c90, a first qword unequal to 2^63 branches
  to 165e2ca. The worker copies stack [20,58) to output [8,40) and writes
  2^63+1 at zero. The other sampled return block 165e3db copies 80 bytes.
* The marker at executor stack +50 selects 2ae601b, bypassing config.
  [58,90) travels via [340,378) into [380,3b8). R15 retains the latter
  address for both formatting paths. AL from the final qword is original
  worker payload byte 48 (decimal). Adding 241 modulo 256 and comparing
  unsigned against two selects the EDI-zero call at 2ae61b3 for 15 and 16.
  The other arm includes 2ae62f9 with the payload pointer and formatter.
* Otherwise 2ae4320 copies 80 bytes to +380 for 564cce0, with output at +d0.
  After the 5654bf0 call, low dword 16 branches to 564cef0, a call followed
  by UD2. The normal copy preserves all 120 command bytes. After the
  2ae4385 cleanup call the executor tests the full qword against 16 at
  2ae4432. On inequality the command occupies parent [10,88).

## Inference and limits

A qword equal to 16 must have low dword 16. Thus the 2ae4436 jump into
2ae6052 cannot supply a second diagnostic on this normal extractor return,
assuming ABI preservation, disjoint frames and no intervening mutation.
The Rust model omits that infeasible edge. It reports the missing-command
call boundary without predicting unwind behavior. It accepts opaque synthetic
storage, including inactive lanes and impossible tags for width controls.
It models neither a safe serialization format nor actual pointer ownership.
Chain and optional fields, parser internals, formatting, callback scheduling,
and effects of terminal calls remain outside scope. A next check is cleanup
and alias behavior on the selected-command unwind path.

## Evidence

- Change types: non-ui
- Test results: Python 3.12.3, Capstone 5.0.7 x86-64 detail mode, pyelftools
  0.32, rustc 1.95.0 (59807616e). GNU objdump 2.42 used for initial inspection.
  Run from the repository root with the indexed capture available.
- Offline logs: [offline.log](offline.log). Before this packet the cited
  observations were separate. Now 291 cases compare 326 records, covering
  every kind byte and five parser heads crossed with seven command tags.
  Five independently compiled mutations must diverge. The replay checks
  indexed bounds against encoded FDE fields and propagates bytes over
  decoded MOV spans. Branch paths are manually selected and checked.
  No binary normalization, registerable function windows or gate credit.
- Repository checks: make doctor completed. make verify stopped at the
  existing tools/elf_index.py packet digest mismatch. Full checks centralized.

```sh
set -e
P=research/work-items/RE-001-node115-i3929-a
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/replay.py" > work/i3929-a.log
diff -u "$P/offline.log" work/i3929-a.log
```

Replay runs `rustc +1.95.0 --edition=2021 -O -o EXE SOURCE` serially
for handoff.rs and temporary variants under work/. Only independent
Rust executables run. No captured code executes.
