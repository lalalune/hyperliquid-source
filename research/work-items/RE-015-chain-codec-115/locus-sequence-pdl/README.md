# RE-015 #3909 Positional pdl after the Locus chain

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision c4697423844be94ef7b0ad8870af19170ea8234a.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5,
Rust 1.95.0 and binutils 2.42 at this commit

```sh
q=research/work-items/RE-015-chain-codec-115/locus-sequence-pdl
bash "$q/../locus-map-defaults/check.sh" >work/pdl-base.log
bash "$q/build.sh" >work/checklog
cmp work/seq.hex "$q/seq.hex"
cmp work/seq.json "$q/seq.json"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log contains digests, versions, raw ELF VA instructions and object
relocations. The complete helper FDEs [0x1d708b0,0x1d7091d) and
[0x3ef1130,0x3ef119d) are called at 0x1f810a7 and 0x41158a7 immediately
after the chain. Each calls the same access helper as element six and
the same boolean reader as the map at 0x1f7eff3 or 0x41137f0.
The error pointer is forwarded at +8. A successful end writes 0x200,
which the caller distinguishes from false and true by testing byte +1
against 2. The length argument is 6. Success saves the flag at rsp+8
for +0xb98 two bytes before the chain. See locus-sequence-chain for
the length template and locus-finish for delimiter and depth handling.

## Implementation and comparison

Previously the sequence stopped at the chain. Independent MIT Rust
in src/node115-chain-name-codec/src/locus.rs now continues through
the required boolean. The shared sequence_element is instantiated by
body.rs with opaque external Rust calls for placement only. State models
the first pointer and flag, usize models an opaque error word. Neither
external declaration is executed. An initial question-mark value exit
produced 96 bytes. An explicit error arm with the two callbacks yielded
109. Two optimized object builds agree. GNU ld resolves both PLT32
calls from sibling xrefs. seq.hex concatenates the linked sections in
seq.json order with decoded byte offsets. Both complete bodies match
raw (218/218 bytes, no masks). Each shifted binding and entry mutation
failed. Proposed registrations only.

The offline probe compares 14,384/14,384 cases using the reader immediates
for both literals, truncations and every incorrect next byte after
each proper nonempty prefix across four chain names and both sites.
Cursor, error and position mutations failed. 36 Rust tests and the
prior map and sequence replays passed. No captured execution.

## Results and limitations

Exact placement covers the two adapters only. Callee bodies, wrong-type
dispatch, cleanup and later fields remain outside this comparison.
No gate requested. Next test the same access path for uaR and resolve
its missing value before the required blp read.
