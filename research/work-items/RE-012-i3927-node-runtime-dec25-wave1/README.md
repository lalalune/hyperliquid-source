# RE-012 #3927, dec25 wave 1: node artifact updater loop (1 FDE, 2,795 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x4e4cbb0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (source locations in `node/src/artifact.rs`).
- **Build condition:** the harness is compiled with `-Cllvm-args=-inline-threshold=239`. See below.

Parts of this function were described before, without a code match:
[RE-001-node115-node-artifact-watermark](../RE-001-node115-node-artifact-watermark/) (the order of query, load and watermark) and
[RE-012-artifact-watcher-sleep-115](../RE-012-artifact-watcher-sleep-115/) (the delay).

## Observed

The function is the body of a supervised thread. It holds the shared lock, the index of the last artifact and the chain, and loops:

1. It asks for the active index of `node-artifact-2`. An error is reported with the location at line 56.
2. If that index is greater than the last one, it downloads `node-artifact-2/<index>.json` with its signatures. An error is reported
   with the index, at line 50, and the index stays as it was, so the next turn tries again.
3. The upload is written to the data cache as `node_artifact_2`. A failed write panics (`unwrap` at line 77). Then the upload is dropped.
4. The build mode is initialised if it was not, the index is stored, and the artifact replaces the old one in the lock scope
   `update_node_artifact` (line 42).
5. It sleeps for 5 seconds.

## What the bytes required

| Source form | Effect |
| --- | --- |
| Inline threshold 239 (225, 230, 240 and 241 work too) instead of the default 250 | the map part of the JSON value drop has cost 240 and stays a function (`0x4e4e020`) at its other users |
| Other code of the crate serializes to and drops JSON values, in the unit of the list code too | `Vec<Bucket>` drop takes the small form of the value drop and is inlined here |
| `ProfiledRwLock` is a newtype that forwards `write` to its record | the lock pointer is loaded before the artifact is moved, its address is formed after |
| The scope closure is written in the call, not in a variable | the address of the lock id is formed before the closure is stored |
| The build mode is read after the artifact is moved out of the download, without a helper | the artifact takes the stack slot of the upload |

With thresholds 200 and 250 the same source gives 2,308 and 1,839 bytes. At 239 without the JSON users it gives 2,506.

## Inferred, not established

- The threshold is a way to reproduce the form. It is not a claim about the node's flags. Another cause could raise the cost of the
  map drop above 250 in the node; the features of hashbrown, debug information and the number of codegen units did not.
- The JSON users in `harness/home/src/json.rs` are stand-ins. Which code of the node shares these units is not known.
- All names except those in the texts and source paths. The newtype is one cause that gives the bytes, not the only possible one.
- The callees are stand-ins and are not credited here. `start`, the function that spawns the thread, is `0x4ec71b0`. It is in the
  harness as the caller and is not claimed.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, the known callees, six source locations and two names
with their texts, eight more texts and the delay. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires
the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.
