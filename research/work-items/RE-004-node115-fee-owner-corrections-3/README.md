# RE-004 node 115 fee owner corrections, wave 3 (issue 3913)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.

Question: who owns the three registered serializers of the one-field record `{ t }`
(`t` skipped at 1970-01-01 00:00:00)? `RE-010-node115-exchange-state-serializers`
matched them and put them under `exchange`, with the owner marked "not resolved".

## Observations (re-derived by `check.py`)

Each window has exactly one caller, and so does every hop above it, up to a
registered fees `FeeTracker` JSON writer. That writer loads the key `referrer_states`.

| Window | Bytes | Was | Call chain (callee to caller) | FeeTracker writer |
| --- | ---: | --- | --- | --- |
| `0x27668a0` | 771 | exchange | `0x258b210`, `0x25af560`, `0x2767200`, `0x254e060`, `0x25b3990` | `0x28b7980` (FeeTrackerLite) |
| `0x3c1edf0` | 771 | exchange | `0x45f8660`, `0x465b4a0`, `0x3c1f380`, `0x460eca0`, `0x46506b0` | `0x3c1cf50` (FeeTrackerCompact) |
| `0x5197d30` | 771 | exchange | `0x501a500`, `0x508ef40`, `0x5198570`, `0x5043aa0`, `0x509d1c0` | `0x54996a0` (FeeTrackerFull) |

- In the middle chain, `0x3c1f380` writes the referrer-state value. It loads the
  keys `c`, `n`, `s`, `b` and `n_per_bucket` and writes the `{ t }` records as a sequence
  under one of them (seen in a capstone listing; `check.py` does not test those keys).
- The rmp twin of the record writer, `0x3c1f260` (273 bytes, unregistered), is reached the
  same way through the rmp referrer-state writer `0x3c1fd80`.

## Inference

The `{ t }` record is an element type inside the fees referrer state. The windows move
to `fees`.

## Registry change

Component and label change only, in `research/byte-windows/exchange-p01.json`.
Ids, bytes, sources and relocations do not change. fees gains 2,313 bytes and exchange
loses them. Nothing is newly matched and no gate changes.

## Limits

- The `t` key test only checks that the window loads a string that starts with `t`.
  The call chain is the evidence of ownership.
- The Rust names of the record and of the referrer-state type are not known.

## Reproduce

    python3 -B research/work-items/RE-004-node115-fee-owner-corrections-3/check.py
