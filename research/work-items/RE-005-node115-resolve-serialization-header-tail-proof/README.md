# RE-005 #3907 · Signed header cleanup across three unwind boundaries

Linux x86-64 node #115 only, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested tree based on 35e1f98ed210f6f29a098700b47c42a10d8479a0.
Worker resolve-serialization-header-tail. Static, non-UI evidence only.

## Question and result

Can ordinary destruction predict the entire out-of-line cleanup sequence
when the shared buffer vector read unwinds after a successful header read?
Three frames have separate cleanup regions. Each entered helper reproduces
the ownership work seen on its own frame's normal path. Six relocation
fields in 270 bytes are independently accounted for, including the four
fields still masked across the current catalogue rows.

| Existing foundation row | Base equal / bytes | Base masked bytes | New object raw | Placed |
| --- | ---: | ---: | ---: | ---: |
| node115-fde-twin-5b10cf0 | 42/44 | 4 | 39/44 | 44/44 |
| node115-upper-twin-5b25910 | 180/187 | 8 | 180/187 | 187/187 |
| node115-fde-twin-5b14c20 | 35/39 | 4 | 32/39 | 39/39 |

Base values come from research/catalogue/byte-coverage.json at the above
revision. The base already accounts for two GOT fields. Our independent
objects start with all six operands zero. Coordinator candidates for
placement upgrades only, zero additional coverage bytes. No registry,
gate, caller or header changes. Seed catalogue empty. FDE index entries
were checked directly against .eh_frame.

## Observations

1. The 748-byte frame at 0x5b56660 calls 0x59d5ea0 at 0x5b566ff.
   The header call has no local cleanup pad. The 0x5824c60 call at
   0x5b56865 lies in LSDA range +499..522, landing at +718. Its ordinary
   tag != 18 path tests capacity and releases a 32-byte-stride buffer
   through the GOT before calling 0x5b1fc50 on rsp+0x378. The landing
   path passes rsp+0x360 to 0x5b10cf0. The latter skips the release for
   zero capacity, restores RDI across the call and tail jumps with RDI+24.
2. Inside 0x5b1fc50, the extended arm calls 0x5b1e320. An unwind there
   lands at 0x5b1fdeb and cleans offset 144 via 0x5b25910. Normal code
   reads the same offset after the call. The helper distinguishes
   2^63 (tree), 2^63+1 (absent), zero capacity and allocated ring
   (capacity times 96). The tree loop calls the same 0x51dda90 iterator
   as both normal parent loops and the first tree in 0x5b1e320.
3. Inside 0x5b1e320, unwind from that first iterator call reaches
   0x5b1e413. It passes offset 104 to 0x5b14c20. That helper selects
   the tree at an additional +8 or releases capacity times 104 for
   a nonempty allocation. Normal cleanup accesses offsets 104 and 112
   and tail jumps to the same 0x524e570 tree destructor.

These are nested protected regions. On an initial unwind from the
innermost iterator the remaining votes precede the optional certificate.
Each LSDA also protects its own cleanup call with action 1 leading to
the common indirect panic path. A second panic during cleanup cannot be
assumed to resume normally. The verifier checks call return PC minus one,
landing entries, resume and secondary destinations. It follows direct
branches from each entry and landing pad, treating calls as opaque with
fallthrough except for the resume and terminal sites. No runtime unwind
or panic was induced.

## Inferences and limits

tail.rs is an ownership projection adapted from the repository's MIT
RE-008-node115-consensus-writer-depth/cleanup.rs and the signed-bundle
layout evidence. alloc.rs reuses the MIT allocator shim from
RE-005-node115-resolve-serialization-59d5ea0-proof unchanged. The
376-byte signed aggregate, independent 96/104-byte ring strides and
optional layout constrain the representation. Private names, signature
contents and opaque non-owning fields remain hypotheses. Retaining the
tree drop and iterator consumer makes those monomorphizations available
in separate compiler units. Only the three listed sections are claimed.
The larger enclosing parent in this build is 653 bytes versus 443 in
the target. Its local implementation and the entire transitive helper
graph remain outside this placement result. No full build or identity
claim.

## Evidence

Run from the repository root with Python 3, Capstone, pyelftools and
rustc +1.95.0 on x86_64-unknown-linux-gnu. Build inputs are local and
sysroot only. The temporary cdylib is never loaded. No Cargo jobs.

```sh
make doctor
make verify
p=research/work-items/RE-005-node115-resolve-serialization-header-tail-proof
python3 "$p/verify.py" > work/header-tail.log
cmp "$p/offline.log" work/header-tail.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) includes commands, compiler version,
LSDA bytes, CFG anchors, object hex, ELF RELAs, target hashes, raw
differences and unwind records. The single-object PIE control has the
right three lengths but 148 and 22 non-field differences in the optional
and vote helpers. The 16-unit ThinLTO build gives 246/246 outside RELAs.
For each PLT32 or GOTPCREL field the verifier compares S + A - P with
the four original bytes using normal-path peer destinations fixed before
reading candidate bodies. No machine code is modified. The GOT slot
has a RELATIVE relocation to 0x635de30. The three helper CIEs match,
as do FDE lengths and bytes from the extent through the CFA program
and padding. CIE references and PC-relative starts are validated by
target decoding separately from this byte comparison. The verifier
rejects an in-memory LSDA mutation landing one byte into an instruction
and checks that substituting the timeout tree destructor for the vote
iterator fails placement.
