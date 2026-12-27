# RE-007 #3920 · Which collateral keys reach the constructor from a sentinel leaf?

dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. MIT. Static ELF VAs.

## Evidence

The [two-span study](../RE-010-node115-dex-disable-precedence/collateral-spans/README.md)
left the sentinel iterator open. [baseline.log](baseline.log) records the
source hash and lines 323–327 of src/dex-registry/src/registry.rs. Its
ring-only projection returns None for this whole input family by inspection.
[offline.log](offline.log) gives focused disassembly, range hashes and
FDE limits checked from .eh_frame (section offset 0xca6ed8, PC-relative
signed dword, .text file offset VA minus 0x1000).

### Observations

Following [creation-exchange](../RE-010-node115-dex-disable-precedence/creation-exchange/README.md),
0x2c46c9a adds 0x90 before the call through 0x64e7c28. Argument +0x58
feeds R8 via stack +0x50. After the index and mode checks, negation at
0x446a0cf overflows only for exchange[0x378] equal to 1<<63.
At 0x446a0d4 the word at +0x380 goes to RAX and RDI. Only a nonzero
word causes RDI to be replaced by +0x390. The +0x388 load is unconditional.
At 0x446a168 the nine iterator words for this branch are
`[p!=0, 0, p, h, p!=0, 0, p, h, if p!=0 { n } else { 0 }]`
for p,h,n at +0x380,+0x388,+0x390 respectively.

0x446a1c4 calls [0x3d71740](../RE-001-node115-l1-quote-keys/README.md).
Tags 0 and 1 take 0x37c3570. Remaining count +0x40 is checked before
the tag. With tag 1, null cursor and h=0 the first step installs p,
zeros the cursor indices and reads the u16 bound at p+0x62.
The leaf step 0x37c36af increments the index. At 0x37c36f9 the two
return addresses are p+8+8i and p+0x64+i. Both first and subsequent
collection sites test the entire status byte against zero before taking
the key. The constructor searches the resulting qwords at 0x446a1f0.

### Inference and limits

Interpret p as root, h as height and n as total entries. Eleven key
slots fit before +0x60. leaf.rs accepts caller-resolved height-zero
roots with matching counts and null roots. Rejection of inconsistent
views is a local safety boundary. No captured pointer is followed.
The poisoned null-root fields test data dependence only. No claim that
these values occur in valid persisted state. Next trace nonzero height
through the first child and the ascent at 0x37c3650.

## Reproduce

From repository root with Python 3.12.14, Capstone 5.0.7 and installed
rustup 1.95.0 toolchain including x86_64-unknown-linux-gnu std, run

```sh
p=research/work-items/RE-007-i3920-115-4469de0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py"
```

## Implementation and comparison

The Python reference uses decoded field offsets and manually traced
cursor transitions. Only independent Rust tests execute on the host
(Apple silicon macOS). No Cargo dependencies. The first host link
warned about xcrun event stream and cache discovery, then succeeded.
Replay also passed. Two optimized Linux object builds with overflow
checks yielded the same hash. No target execution, compiled byte
comparison, normalization, helper ownership change or gate credit.
The constructor packet from [PR #52444](../RE-007-node115-dex-registry-create-perp-dex-4469de0/)
covers the same caller. Its `L1Map<Token, u64>` stand-in does not establish
the underlying status type. This projection keeps the observed status bytes
and exercises only null and height-zero roots. No second window is claimed.

All 4096 ordered vectors and 45056 membership checks passed. Cases cover
one null root and all zero/nonzero masks for lengths 0 through 11,
including high keys and statuses 2, 128 and 255. A bit-only filter
changes 4035 vectors, reversal changes 4017 and unconditional count
loading changes one iterator state. Eight Rust rejection checks cover
wrong resolution, truncated views, height, count, capacity and tag.
The height word at +0x388 is loaded before the null test at the caller.
The null-root control accepts exactly 0x390 bytes with nonzero height
and rejects 0x38f bytes. It requires no count word at +0x390.
These comparisons depend on static interpretation of the selected paths.
