# RE-005 · Caller frontier of the 65 serialization windows

- Component: `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which functions outside the matched serialization windows call into them, and how
  many of those are not registered yet? This localizes the boundary of a function denominator;
  it does not state one.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) is the raw output of `frontier.py`.
[The unit test](../../../tests/test_serialization_caller_frontier_115.py) recomputes the census.

Proof of change: [frontier.py](frontier.py) reads the window set from
[the unwind records](../RE-005-node115-bincode-fork-unwind-records/records.json) and measures
edges in the target. [census.json](census.json) lists every caller FDE with its edges.

## Method

- Direct edges: `call`/`jmp` rel32 whose destination is a window start, kept only when capstone
  decodes that instruction at that address in the containing FDE.
- GOT edges: `call`/`jmp [rip+disp]` through a `.got` slot whose `R_X86_64_RELATIVE` addend is a
  window start.
- Data references: other `R_X86_64_RELATIVE` words whose addend is a window start (vtables).
- Registry status: the extent looked up in `research/byte-windows.json` and its shards when the
  census was written. It is a snapshot and is excluded from the reproducibility check.
- Location partition: membership in the 100-FDE `Location` partition of
  [the cross-CGU identity packet](../RE-005-node115-bincode-fork-cross-cgu-identity/README.md).

## Result (registry snapshot of this commit)

| Measure | Count |
| --- | ---: |
| Windows | 65 |
| Caller FDEs (inside the window set) | 18 |
| Caller FDEs outside the window set | 191 (116,724 B) |
| Edges (`call` / `call` through `.got`) | 577 / 31 |
| `.got` slots holding a window start | 7 |
| Other RELATIVE words holding a window start | 25 |

| Outside callers by registry status | In `Location` partition | FDEs | Bytes |
| --- | --- | ---: | ---: |
| consensus | no | 34 | 13,108 |
| consensus | yes | 12 | 5,397 |
| node-runtime | no | 5 | 1,903 |
| node-runtime | yes | 2 | 1,100 |
| transport | no | 3 | 1,132 |
| unregistered | no | 78 | 55,679 |
| unregistered | yes | 57 | 38,405 |

## Observations, inferences and limits

- Observation: 135 caller FDEs (94,084 B) that call a matched serialization codec are registered
  nowhere. 78 of them do not reference a bincode-fork `Location`, so the earlier 100-FDE partition
  did not list them.
- Observation: the edges agree with earlier packets, for example 0x2cd7830 calls 0x2cd7d90 at
  +0x13 and +0x46 (RE-008 signature limbs), and slots 0x64e7f70/0x64e7f78 hold 0x5822490/0x5822700.
- Observation: no window is reached by a `jmp` tail call in this census.
- Inference: most outside callers are caller-crate monomorphizations (record codecs inlining
  bincode-fork generics). Whether each belongs to `serialization` or to its caller component is an
  ownership decision this packet does not make.
- Not covered: indirect calls through registers, callers of functions not in the window set, and
  inlined codec code with no call edge at all. No window, gate or byte credit changes.

## Reproduce

~~~sh
python3 -B research/work-items/RE-005-node115-serialization-caller-frontier/frontier.py
(cd research/work-items/RE-005-node115-serialization-caller-frontier && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_caller_frontier_115
~~~

Needs Python capstone. The target is parsed, never executed.
