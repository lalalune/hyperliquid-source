# RE-012 — node_disabler periodic poll 0x5a6d200: near match

Component `node-runtime`, Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Window `0x5a6d200..0x5a6d385` (389 bytes, one `.eh_frame` FDE, panic
Locations `node/src/node.rs:964:46` and `:966:30`). The captured ELF was read
as data only. Nothing was executed except our own rebuilt Rust.

## Evidence

Change types: non-ui. Partial result for the poll. The request drop glue
`0x5a4bab0..0x5a4bb4c` (156 bytes) is reproduced on every non-relocation byte.
That interval is registered once, by the independent packet
`RE-012-node115-node-disabler-launch` (commit f2247832d), whose rebuilt body
has the same SHA-256 (`c2b96cc2...`). This packet adds no second candidate. No
gate change.

Test results: [validation.txt](validation.txt) records the toolchain, the model
build and the verifier output. `tests/test_node115_node_disabler_poll.py`
re-checks 12 byte facts, 5 call targets, both Locations, the 13-byte name
literal, four fail-closed controls, the records and the manifest.

Proof of change: [model/](model) is a clean-room Rust model built by
[build.sh](build.sh). It reproduces the whole frame layout and every call
contract of the poll. 79 of 87 normalized instructions agree. Five residual
hunks remain (listed in [records.json](records.json) `model_comparison`).

## Reproduce

```bash
p=research/work-items/RE-012-node115-node-disabler-poll
bash $p/build.sh work/nr/pkt
python3 -B $p/verify.py artifacts/node/115/hl-node --self-test --model work/nr/pkt/model.o
python3 -m pytest -q tests/test_node115_node_disabler_poll.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Observations (target)

- State byte at +0x11c: 0 start, 3 suspended, anything else panics with
  Location 964:46. State 0 goes straight to the wrapper call, without copying
  the upvars.
- Frame: request 0x00..0x78 (tag byte 0, dropped by `0x5a4bab0`), owner `Arc`
  at 0x78, sleep future 0x80..0x118 (poll `0x5a2f550`, drop `0x5a52790`),
  32-bit address at 0x118.
- Wrapper `0x4f28340` gets the owner data + 0x130, a pointer to a stack
  closure holding four pointers (owner data, address, request, name holder),
  `edx = 0` and Location 966:30. The name holder is a stack triple
  (0, `0x93b0a9`, 13) = `node_disabler`.
- Then the sleep argument is set to binary64 10.0 and its state to 0, and the
  sleep future is polled. Pending stores state 3 and returns an explicit
  `al = 1`. Unwind releases the owner through GOT slot `0x64e6f18`, drops the
  request and stores state 2.

## Results (rebuilds)

Nine configurations are recorded in `records.json` `experiments`. The decisive
steps were these. An `async fn` copies its upvars, so the target code is an
`async move` block. An untagged request shifts offsets, so the request has an
explicit tag byte. In an rlib the wrapper is called through the GOT. In a bin
with one CGU its arguments are folded. In a bin with several CGUs the call is
direct with live arguments. An upstream owner type with `-Zshare-generics=yes`
turns the owner `drop_slow` call into a GOT call. Final model: rustc 1.95.0,
vendored tokio 1.53.1, `opt-level=3`, `panic=unwind`, `codegen-units=256`.

Residual: (1) target re-materializes `al = 1` on Pending; (2) one `lea` is
scheduled earlier; (3) the sleep-poll landing pad sits right after the resume
panic instead of at the end.

The same build reproduces the request drop glue `0x5a4bab0` on all 156
non-relocation bytes ([request-drop.hex](request-drop.hex), `records.json`
`records[0]`). Its 9 relocation fields bind 6 model symbols to 6 target
addresses one to one: GOT slots `0x64e72b0`/`0x64e72b8` for the two `Arc`
releases, `0x5a59d10` for the field at +0x28 and a tail call to `0x5a3d570`
for the field at +0x50. The model types of those two fields are placeholders.
Only their out-of-line drop calls are compared.

As a side check, the same model family independently reproduces the
already-matched callees `0x5a2f550`, `0x5a52490` and `0x5a55e70` exactly.

## Inferences and unknowns

Inference: all three residuals follow from the sleep poll being a separate
shared definition in the real crate (10 callers), so its `i8` result carries
no known range. In the small model the sleep poll stays a local copy in the
caller CGU even with 256 CGUs and
`-Zcross-crate-inline-threshold=never`. Not tested: reproducing the real CGU
partition. Unknown: the real type names, the wrapper body (`0x4f28340`, 2353
B) and the bodies of `0x5a59d10` and `0x5a3d570`. No byte identity is claimed for the poll.
