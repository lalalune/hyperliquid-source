# RE-009 · Quoted-duration formatter, two identical copies (`0x15ea310`, `0x46dd3a0`)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` (issue #3923). The original `0x5615f60` (575 B) is registered as
`node115-fp-abci-state-diagnostic-quoted-duration-5615f60` from
[RE-009-node115-abci-evm-filter-identity](../RE-009-node115-abci-evm-filter-identity/README.md).

| Function | #115 half-open FDE | Bytes | Equal before relocation | Equal outside RELA fields | Fields, same destination |
| --- | --- | ---: | ---: | ---: | ---: |
| Copy | `0x15ea310..0x15ea54f` | 575 | 509 / 575 | 503 / 503 | 18 / 18 |
| Copy | `0x46dd3a0..0x46dd5df` | 575 | 503 / 575 | 503 / 503 | 18 / 18 |

Both bodies are relocation-qualified, not raw-equal (the rip-relative displacements differ because the code sits at another
address). They are newly registered as two first-party abci windows (1,150 bytes); no registered window overlapped either
extent before this packet. No gate in `research/progress.json` changes.

## Method

No new compile. [dupes.py](dupes.py) reads the registered source body of `0x5615f60` (checked against its registered
`body_sha256`) and its relocation list, compares it with every 575-byte `.text` FDE of #115, and for each qualifying FDE
decodes all 18 relocation fields and resolves GOT slots. A copy counts only when every field reaches the same final
destination as in `0x5615f60` (same data tables and strings, same std float-format callees `0x167c040`, `0x167bc20`,
`0x167c360`).

## Observations (offline.log, compiled.json)

* Exactly three 575-byte FDEs qualify, and all three have identical destinations: `0x15ea310`, `0x46dd3a0`, `0x5615f60`.
* References: `0x5615f60` by `lea` in `0x5829d20` (abci state diagnostic duration), `0x46dd3a0` by `lea` in `0x41ca380`
  (registered foundation twin of that function), `0x15ea310` by the relative pointer at `0x63fe770`.
* Negative controls ([controls.py](controls.py), columns: field offset, kind, original destination, candidate destination,
  same/gotsame, GOT targets, registered windows at the candidate destination, callee sizes): other relocation-qualified
  same-size FDEs are not identical copies and are not counted. `0x2754c70` versus `0x420b9c0` calls drop helpers of
  216 and 43 B instead of 314 and 171 B (another generic instance); `0x5641090` versus `0x3d13b10` calls a 3451 B
  instead of 3627 B drop; `0x14d3480` versus `0x2772a90` reads another data address and calls a 419 B instead of
  127 B formatter.

## Inferences

* The three bodies are one function (the quoted-duration Display path) emitted in three codegen units and not merged by the
  linker. The source model of the original packet applies unchanged.

## Not established

* Which source item reaches `0x15ea310` through the pointer at `0x63fe770` is not decoded here.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-quoted-duration-copies/dupes.py
    python3 -m pytest -q tests/test_abci_quoted_duration_copies_115.py
