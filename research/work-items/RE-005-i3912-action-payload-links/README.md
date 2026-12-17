# RE-005 · #3912 · Direct and GOT references in Action payload serializers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are original ELF virtual addresses. Offsets are relative to each FDE start.

## Evidence

- Change types: non-ui
- Test results: [Offline output](validation.txt) on base `8fffdce39e334fd1113da16358e686ac06fca9fc` with these changes. All 68 focused tests, 102 action-wire tests and eight alternate serializer tests passed. Clippy passed for action-wire. The earlier repository-wide test run had failures outside this focused run.
- Proof of change: [Comparisons and remaining masks](comparison.json), [decisions and observed addresses](operands.tsv), [linked Rust sections](placed.hex). Of 223,649 bytes across 328 complete FDEs, 198,138 agreed before and 208,089 agree now. All agree outside the 4,048 remaining fields. None are fully raw-equal.
- Runtime logs: [Commands, original failures and controls](validation.txt). Only independent code ran. Captures were read as data. The checkout prefix is redacted.

## Which calls can other serializers predict?

The [five JSON](../RE-005-i3912-action-enum-calls/README.md) and
[six MessagePack](../RE-005-i3912-action-rmp-fields/README.md) dispatchers
supply 1,000 direct calls to 972 distinct child FDEs. Decode the calls
from the previously linked Rust sections after verifying all eleven
sections against #115. Associate each edge with the Rust arm symbol
from [the compiler records](../RE-005-i3912-action-dispatch-calls/README.md).
Some arms share an address.

The [alternate Rust harness](../RE-010-alt-action-serializers/README.md)
matches 732 of those children outside compiler relocation fields.
Exclude records rejected by the [reuse audit](../RE-005-node115-reuse-callee-audit/README.md).
Require the same complete record in both serializer archives, a
first-party payload symbol, literal-based identification in
the archive and agreement with a parent arm symbol. All 475 remaining
functions have one parent dispatcher each. [The selected 328](starts.txt)
are the intersection of that set with the windows whose current source
in the base revision is the alternate harness's `bodies.bin`. Preserve
all 328 originals as prior candidates, including 11 reuse labels. The
other 147 are additional checks only. Leave their registered sources
alone.

[payload_links.py](payload_links.py) makes predictions separately for
each function. The existing compiler archive was itself matched against
this target. The question here is whether the withheld **operands** are
predictable given that prior identification.

1. Exclude every peer with the same Rust payload symbol **or** the same
   unlinked body hash. Each prediction receives the remaining functions'
   bytes. The tests also substitute 00 and FF throughout the excluded
   functions and repeat all decisions.
2. Group PLT32 operands by shortened compiler symbol and parent
   dispatcher. Group GOTPCREL operands by shortened symbol across
   dispatchers. For each peer, decode its destination from the signed
   four-byte field. A repeated call in one function contributes just
   one caller. Keep all conflicting destinations, including singletons.
3. Require a single destination, four distinct peer symbols and four
   distinct peer body hashes. For example, at `0x2406120+109`, 25
   distinct symbols and 25 different sections agree that the MessagePack
   string writer starts at `0x25e8bf0`. The Rust branch field is
   `0x25e8bf0 - (0x2406120 + 109 + 4)`. No target byte is inserted
   into the Rust section.
4. Require an exact FDE start for direct branches. For GOTPCREL, check
   the aligned slot in `.got` against `.rela.dyn`. Relative relocations
   must resolve to FDE starts. The external GLOB_DAT slot must name
   `memcpy` in `.dynsym` and `.dynstr`. That verifies the slot only.
   The 58 external references include 56 loads into RBP and two calls.
5. Compare the placed Rust sections with the entire FDEs. In the
   [tests](../../../tests/test_action_wire_payload_links_115.py), shift
   each new destination by eight bytes, corrupt a fixed byte of each
   body, introduce a single dissenting peer, substitute an external symbol
   and reverse the links to recover each original section.

### Selection limits

The four-peer threshold is empirical and specific to this image. The
following trials include all 475 functions. The tests of a given
function exclude its own family of equivalent bodies as described
above. Peers can occur in more than one trial. The figures measure
internal consistency on this image, without a separate validation build.

| Required distinct symbols and body hashes | Correct | Wrong |
| ---: | ---: | ---: |
| 2 | 3,959 | 4 |
| 3 | 3,792 | 1 |
| 4 | 3,702 | 0 |
| 5 | 3,634 | 0 |

The four weaker-rule counterexamples are retained. At `0x2bdcd70+316`
the shortened Content drop symbol leads three peers to the wrong
destination. That site remains masked. Agreement does not prove that
every peer has the same generic specialization or inner callees.

### Result for the 328 registered windows

| Kind | Placed | Remaining |
| --- | ---: | ---: |
| PLT32 | 2,214 | 1,497 |
| GOTPCREL | 479 | 17 |
| PC32 | 0 | 2,534 |

The direct calls reach 48 addresses. The six local GOT slots account for
421 references, the external slot for 58. Of the 1,514 open symbol
fields, 940 have conflicting choices, 273 have no eligible peers and
301 lack sufficient independent symbols or bodies. The decision log
lists each candidate as address, symbol count, body count. The final
column gives an FDE start for local references or the external dynamic
symbol index. All 2,534 PC32 references to literals, tables and data
remain masked. This adds no FDE coverage and establishes neither a
component denominator nor an identity gate.

## Updating the archive without changing earlier results

The incoming SpotDeploy correction in `0f0dcad246` changed the alternate
serializer record from 4,057 to 4,114 functions. It removed the earlier
StartFeeTrialAction comparison at `0x36ab130`. The present comparison
omits that FDE and 14 previously proposed placements there. No new
SpotDeploy comparisons enter this peer set.

Replaying the earlier dispatcher evidence on the new archive failed
six tests and one setup check. The earlier search now placed 689 calls
where it had placed 678. Its larger search population also removed the
need for a previously required compiler candidate. The original snapshot
already preserved by the reuse audit expands to the exact 4,057 input
records. [dispatch_calls.py](../RE-005-i3912-action-dispatch-calls/dispatch_calls.py)
checks their canonical JSON digest before using those records again.
The section hashes are checked against the original prefix of the live
archive. This restored all but two checks, both tied to the file hash
of the deploy module.

For those two reports, [enum_calls.py](../RE-005-i3912-action-enum-calls/enum_calls.py)
verifies the current file and recovers the prior module text in memory
by reversing the one changed RegisterToken2 field type. It checks both
file digests. The new test compares all five enum schemas and all 80
struct schemas with the live source. Only the deploy file digest differs.
The corrected Rust code remains in use. Earlier logs, observations,
decisions and compiled sections remain unchanged.

## Replay

From the repository root with the pinned capture and offline dependencies
available, use the environment in [validation.txt](validation.txt).

```sh
python3 -B research/work-items/RE-005-i3912-action-payload-links/payload_links.py
python3 -B -m unittest -v tests/test_action_wire_payload_links_115.py
```
