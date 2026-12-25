# RE-001 #3929 — What serializes each nested ABCI response?

- Component abci, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference `68dbf2dc5f`. Static comparison of one first-party struct
  serializer in the unattributed S3 residual. All addresses are ELF VAs.
  The observed fields and branch structure support a layout witness.
  Exact source types and the inner response encoding remain open.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), GNU readelf 2.42, Capstone 5.0.7, pyelftools 0.33 and
the cached locked dependencies, use fresh output directories.

```sh
p=research/work-items/RE-001-node115-abci-nested-response
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/nested-response-a work/nested-response-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
```

Initial capture used `--record` followed by `--register`. The checker
compares the compiled symbol and records, normalizing unstable compiler
symbol suffixes via the runtime-config-rmp replay helper. No target or
probe execution. The two output directories reproduced the same symbol
bytes, relocation roles, frame rows, helper comparisons and stdout.

## Evidence

The .text range [0x54835f0,0x5483849) is one complete FDE without LSDA.
RE-017-abci-result-digest-115 identifies the response collection route.
The checker traces 0x531bff0 through calls at 0x531c0a8 and 0x531c1c9
to 0x531e200. The latter calls this writer at 0x531e718, 0x531e959
and 0x531eb8e. The two loop increments at 0x531e971 and 0x531eba6
advance r15 by 64. This sample establishes use in the ABCI result
path without assuming exclusive use.

The writer chooses map or array length 2 (calls at 0x5483624 and
0x5483656). The key and type references are

| Site | Target | Bytes |
| --- | --- | --- |
| 0x548366d | 0x459fa4 | user |
| 0x5483696 | 0x935ee7 | Address |
| 0x5483707 | 0x929ae0 | res |

At 0x548368b the writer compares byte +40 to 1. It passes +41 to
the newtype serializer at 0x52f7bf0 on the present path. The second
field passes the record base to 0x59229a0. The independent Rust
derive uses Option<Address> with a 20-byte newtype and a 40-byte
opaque payload. Its five words only maintain the helper boundary.
Their serialization is a stand-in and carries no semantic claim.

## Implementation and limits

`build.sh` uses the locked RE-006-node115-orderbook-twap-writers
harness dependencies. As in RE-001-node115-row-pair-elements, it
builds temporary copies of licensed rmp 0.8.14 and rmp-serde 1.3.0,
exposes FallibleWriter and separates tuple and dynamic header inlining.
The probe uses ThinLTO, opt-level 3, overflow checks, four codegen
units, import limit 100 and the extra codegenprepare pass. An exploratory
four-unit build without that pass had the correct length but disagreed
at offsets 479, 483 and 484 in the finish_grow result test. The
buffered sibling at 0x5483230 also failed (603 versus 664 bytes).

`objects.bin` is the unmodified rustc symbol. `records.json` retains
the target and source hashes, raw differences and all 11 displacement
fields. Raw equality is 564/601 and fixed equality is 557/557. The
three PC32 literals match independently. Resolve these and eight PLT32
calls with their observed destinations and addend -4 for 601/601.
All 16 decoded CFI rows agree after PC rebasing and whitespace
normalization. Single-byte flips at all positions and truncation by
one are rejected (602/602). No vtable or indirect call in this extent.

The seven helper destinations are outside credit. Five have different
lengths, including 544 versus 547 for the result serializer. The two
allocation helpers agree on fixed bytes only in this check. Whole-ELF
linkage and helper unwind remain open. No gate requested. Next resolve
the buffered serializer's map-header inlining and its 0x5922bd0 call.
