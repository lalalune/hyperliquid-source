# RE-006 #3911 · The exemption closure of the rate-bucket constructor

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation for the bytes, inference for the source. One new byte window, no gate change.

## Question

The [transport function list](../RE-012-i3911-transport-binary-inventory/README.md) counts `0x4783530` (`xor eax, eax; ret`)
and had no window for it. Is it the function that our constructor stores at the same place?

## Result

Yes. The constructor `0x4784130` loads the address of `0x4783530` at +843 (field +846). In the build of
[rate-buckets-call-once](../RE-006-node115-transport-4of4-dec24-rate-buckets-call-once/README.md) the relocation at +846
names a function of 3 bytes: the closure `exempt: |_| false`, compiled as an instance of `FnOnce::call_once`.

| Checked against #115 | Result |
| --- | --- |
| Body | 3 of 3 bytes equal, no relocation field, so nothing is placed |
| FDE program, CIE, `.eh_frame_hdr` entry | equal ([results.tsv](results.tsv)); neither side has a personality or LSDA |
| Reference | constructor +846 reaches it, in the build and in #115 |

The window is in `research/byte-windows/serialization-mod-dec24-transport-closures.json`. It has no dependency tag: the
symbol is a `core` generic, but its whole code is the closure written in the constructor. The `call_once` rows of the
`node-runtime` argument validators are treated the same way.

## Limits

- Three bytes identify nothing alone; many functions could have them. The evidence is the reference from the constructor.
- #115 shows a function `fn(IpAddr) -> bool` that returns 0. That it was written as a closure, and the field name
  `exempt`, are inferred.

## The storage row 0x2ddea30

The same commit changes the registry row `node115-dcopy-2ddea30` to the body that
[route-release](../RE-009-i3910-storage-dec24-route-release/README.md) placed without reading the window (its
`proposed-window.json`). The id stays and the old row is kept as `prior_candidate`. The evidence is that packet's, not this one's.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-rate-exempt-closure
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # two builds side by side, about 30 seconds
    python3 -m unittest tests/test_transport_4of4_dec24_rate_exempt_closure_115.py

[offline.log](offline.log) is the output of the second command.
