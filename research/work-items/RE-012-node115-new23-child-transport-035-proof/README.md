# RE-012 #3911 · HeaderCaseMap input to the #115 original-case block

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1. MIT. Non-UI.

[Transport 11](../RE-012-node115-part-transport-11-proof/README.md)
established the writer plus blank line represented by
`src/node115-http-header-writer/block` and left the equality producer open.
This packet binds the spelling argument for that branch. The child depends
on node115-http-header-writer by path. No source, registry or gate changes.

## Observations

[Static replay](offline.log) checks six catalogue body hashes against the
ELF, indexed ranges and actual PC-relative FDE fields. The seed list is
empty. The log gives selected normal paths in instruction order, with
helper slices printed separately. The following is a manual data-flow
argument over those instructions, supported by verifier field checks.

* For existing table and successful allocation, 0x2e88100 copies six
  16-byte chunks from the incoming RDX object to the allocation. At
  0x2e88196..0x2e881b8 it passes the stack copy of the 16 bytes at
  0x455e90, allocation and 0x645b920 in RSI, RDX and RCX to 0x2e957a0.
  The separate old-value arm calls slot +24 and compares its result to
  the same data. That arm is excluded from the vacant path.
* Take available growth, a first probe group of empty controls, and a
  valid table with at least 16 buckets. The helper uses key high qword
  shifted right 57 as control (0x7c), and its low bits masked by the
  table mask as starting index. The first vacant lane is zero. At
  0x2e958dd it writes the tag. For B = controls - 32 * index, the stores
  at 0x2e95920/27/2b write key at B-32, allocation at B-16 and vtable
  at B-8. RCX holds B while R8 holds the negated scaled index.
* Given that table unchanged and nonempty at [r14+0xd0] in 0x2e7a850,
  0x2e7b091 and 0x2e7b0a9 materialize the high and low key halves.
  The 16 lanes at 0x455e80 equal the computed tag. On first-lane match
  the consumer forms the same B in R8 and checks both halves before
  loading RBX and RAX from B-16 and B-8.
* Two R_X86_64_RELATIVE records at 0x645b920 and +24 bind drop
  0x2e87750 and method 0x2e86c00 around size 96 and alignment 8.
  The latter copies 0x455e90..0x455ea0 to [RDI]. At 0x2e7b12f RDI is
  rsp+16. Both XORs therefore vanish, and OR sets ZF. The JE at
  0x2e7b143 selects 0x2e7b9bb. Under normal callee preservation RBX
  survives and becomes RSI to 0x2e77070, alongside primary R14, output
  from [rsp] and flag from [r12+0x21]. Null table, zero count and failed
  second equality instead lead to 0x2e7b149.

## Inference and uncertainty

Coordinator candidate for the unresolved 0x2e86c00 Any::type_id row is
hyper::ext::HeaderCaseMap, key in memory order
`a0b6cf605cc1a8db60c4b0a171046df9`, vtable 0x645b920.
Independent support comes from the registered 314/314 raw match for
HeaderCaseMap drop glue and the receiver's spelling role. Equivalent drop
glue could be shared. This is conditional type attribution. No proof
that a live request connects these two functions or that the fixed-buffer
child reproduces native growth, ABI, alternate paths or TCP traffic.

The registered Client candidate differs at 572/5470 bytes. Exactly 16
non-relocation differences (offsets 2115..2122 and 2139..2146 inclusive)
are the two immediate fields, independently accounted for by the shared
data. The remaining 556 differences lie in relocation fields. These are
catalogue comparisons, with no new masks, rebuild, patching or byte credit.
The caller stays unmatched. No new Rust or compiled excerpts.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32. Five independent in-memory
bit flips after authentication must fail for the named reason, followed
by restored-input success. [Child tests](tests.log) exercise the logical
block contract separately. Blank lines are removed from test stdout.

```sh
set -e
p=research/work-items/RE-012-node115-new23-child-transport-035-proof
python3 "$p/verify.py" >work/035log
cmp "$p/offline.log" work/035log
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-http-header-writer/block/Cargo.toml --target-dir work/035target --test block -- --test-threads=1 >work/035raw
sed '/^$/d' work/035raw >work/035tests
cmp "$p/tests.log" work/035tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`make doctor` passed. `make verify` verified 39 imports then stopped in
verify_packets on a digest mismatch for src/node115-frame-stream/src/lib.rs
on the tested base. Initial checkout f9da05f51bbdb6ffc24375b003743eac78660f8a
had instead stopped on src/node115-agent-erase-state/nonce.rs. Neither
file was touched. GitHub PR checks and full suite remain with integration.
