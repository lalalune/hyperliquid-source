# RE-006 #3911 · Blind values for transport fields that were only read, wave 1

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux.
- Claim: observation. No window, registry entry or gate changes.

## Question

[transport-relocations-final](../RE-012-i3911-transport-relocations-final/README.md) made 153 windows equal to #115 in every byte, but
it read 1,633 of the relocation fields from #115. For those fields "raw-equal" says nothing about the source. The raw-equal
waves later placed some of these windows blind. 800 fields in 52 windows had no blind value at all. What do the compiled sources
say about them, if the windows are not read?

## Result

The compiled bodies of 34 windows, with 756 fields that the final packet read ([records.json](records.json)):

| Fields | |
| ---: | --- |
| **501** | placed without reading the windows, and equal to #115 |
| **43** | placed wrong |
| 212 | open: no rule gives a value that I would keep |

441 of the 501 are among the 800, so **359 transport fields are still only read**. Only 0x57e2590 is complete.

| Rule | equal / placed | Rule | equal / placed |
| --- | ---: | --- | ---: |
| `content` | 289/298 | `tls` | 4/4 |
| `beside` | 56/56 | `sole` | 4/6 |
| `sibling` | 54/65 | `library` | 2/3 |
| `local` | 48/61 | `piece` | 6/6 |
| `range` | 22/25 | `run`, `group` | 1/1 each |
| `witness` | 14/18 | | |

## The 43 wrong values

They stay in the records with `"equal": false`. No source is corrected here.

- 16 name another copy: a function with the code of the one that #115 names.
- 8 are constants. Five belong to 0x5ab1ce0 and 0x5ab20d0: the witness is a function of another object, whose constants are equal.
- 19 name a function with other code. Examples are `RawVecInner::do_reserve_and_handle` in the three report writers, `anyhow::Error::msg`,
  and `Rx::pop` of 0x5ab6df0, whose item type is a stand-in. The code of the window is the same, so the comparison outside the
  relocation fields could not show this.

## Method

All 158 windows of the final packet are `0xCC` in the image that every lookup reads. The harnesses are those of the unwind and data
packets named in [verify.py](verify.py). The rules are those of [raw-equal wave 8](../RE-006-node115-transport-4of4-dec24-raw-equal-wave8/README.md) and
[own-window-placement](../RE-006-i3911-transport-dec24-own-window-placement/README.md), unchanged. [local.py](local.py) adds one:

- `local` replaces every guess among equal copies (`near`, `near-ref`, `named`, `follow`, `unanimous`, and `witness` with several copies). It takes a
  copy only if the one nearest to the window is also the one that the nearest other user takes. On other functions of #115 this
  is right 2,861 times of 3,005. In these windows it is right less often, 48 of 61.

If several compiled functions have the code of a window, a field gets a value only where they agree.

## Limits

- The rules were not chosen blind. A trial on 41 of the windows showed that neither guess is good alone, and I then required both.
  The rate on other functions is the independent number; the table above is not.
- `sibling`, `range`, `beside`, `piece`, `group` and `local` assume link order. `library` takes the identity from the registry.
- An equal value supports the source; it does not prove the name or the type in it.
- 18 of the 52 windows are not here: for some no registry-free harness was built, for others earlier packets left only a few fields.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-read-fields-wave1
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 20 harnesses twice, about four minutes
    python3 -m unittest tests/test_transport_4of4_dec24_read_fields_wave1_115.py

[offline.log](offline.log) is the output of the second command.
