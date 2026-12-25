# RE-004 #3913 · Rolling fee volume readers and their actual deque search

Linux x86-64 #115 only, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The file [base](base) gives the tested parent. Static non-UI change confined
to this packet. [Verifier](verify.py), [offline proof](offline.log) and
MANIFEST.sha256 cover the experiment. No captured code runs.

## Proof of change

The [twins](../RE-004-node115-rolling-window-twins/) used a black_box search
wrapper, panic abort and a fixed destination table. That left open whether
the outgoing PLT32 symbol could itself compile to the node search, which
copy it would reach, and whether unwinding agreed. Rebuild their MIT
src/lib.rs unchanged against the [pair](../RE-004-fees-rolling-pair/)
MIT map implementation with direct VecDeque binary_search_by and that
packet's actual manifest and lock, including panic unwind. The temporary
build uses only these existing project sources and vendored dependencies.
This tests a compiler configuration, without inferring the production graph.

| Reader FDE | Raw object | Outside RELA | Predicted fields | Decoded CFI |
| --- | ---: | ---: | ---: | ---: |
| 0x5b012a0..0x5b01591 | 718/753 | 709/709 | 11/11 | 16/16 |
| 0x5b015a0..0x5b01891 | 718/753 | 709/709 | 11/11 | 16/16 |

**Observation.** The same ET_REL symbol referenced at +507 in both
objects defines a relocation-free 320-byte helper. Its bytes and single
CFI row match 0x24ccbe0, 0x4551c20 and 0x57f8750. The helper is already
registered under foundation. Both 14-day drivers 0x54c6f10 and 0x54c7b10
pass R15+128 to the first reader, then R15 to the second, adding the
second return to the saved first. Use these call roles for identification.
The historical perp/spot symbol names do not establish economic ownership.
See src/node115-fees/src/selection.rs for the exchange and DEX interpretation.

**Placement inference.** Use the closest exact helper FDE by start address.
Disjoint calls from 0x22f06c0 and 0x276d1d0 select the first copy, and
0x3674670 selects the second. This predicts the third for both readers.
This is a local empirical prediction checked against both linked calls.
No general linker rule or blind discovery is claimed. The original
destinations were public in the twins evidence. Only the separate
two-lane consumer at 0x3674670 supplies the other six operand roles.
The verifier derives them from its ELF fields by compiler symbol class,
checks RELATIVE destinations, panic text and file/line/column data, then
compares S+A-P directly for every reader field without rewriting code.
The log contains the unlinked hex, RELA types (2 PC32, 4 PLT32, 9 GOTPCREL),
symbols, addends and predictions. The two caller bodies explain 70 raw
differences across 88 field bytes. No new registered bytes are claimed.

**Controls and limits.** The initial all-instructions reachability test failed
on alignment NOPs at +0xf8, +0x113 and +0x25e. Require exactly these three
unreachable NOPs per body and 191 reachable instructions. Reject both
wrong helper placements per reader, 22 damaged displacement predictions
and two line-bit corruptions of actual Location records. Compare CFA and
register rules at relative PCs, without claiming raw .eh_frame equality.
The overflow hook remains external. Its compiled implementation, linked
data object identity and the date and panic callees remain separate work.
The quantity Location maps by the peer's use, not by matching local
source coordinates. Positive driver xrefs do not exhaust indirect users.

## Scope at the tested parent

Fees is 3/4 with identity false. Of 32 distinct mapped inventory in_closure
starts, 25 have same-start byte windows. This intersection is a diagnostic,
not an ownership denominator. The four tracker extent failures at
0x3c15ba0, 0x3c16680, 0x3c193d0 and 0x3c1ae50 and three 6680-byte folds
at 0x2beafb0, 0x54c2af0 and 0x54c4510 account for the seven missing
starts. Pretty writers 0x5497eb0 and 0x5499f70 also fail extent.
None of the fourteen supplied leads has a same-start aligned window.
Bracket membership alone cannot assign the remaining leads. The two
readers were source-cited outside that closure and now have registered
comparisons plus independent driver edges. The catalogue's 402 fees
implementation windows have 26,187 raw differing bytes before placement.
Report these two as placement and unwind evidence for existing rows only.
Whole-module ownership, dependency, data and ELF identity remain open.

## Offline replay from repository root

With the #115 FDE index present, run

```sh
p=research/work-items/RE-004-node115-close23-fees-proof
python3 "$p/verify.py" > work/fees-replay.log
cmp "$p/offline.log" work/fees-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier invokes cargo +1.95.0 build --release --offline --locked -j2
with -C save-temps. Vendored chrono warns about cfg bench on stderr.
make doctor passed. make verify authenticated the node and then failed
in verify_packets.py on the unrelated src/node115-agent-erase-state/nonce.rs
digest. No shared state, registrations or gates changed.
