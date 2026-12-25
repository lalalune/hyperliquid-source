# RE-002 #3929 — Linux x86-64 #115 libm and the EMA selector

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Addresses are ELF virtual addresses before load bias. Object offsets are relative
to the rebuilt TimedEma::observe section. All changes are confined here.

## Question and result

Does the existing Rust [EMA](../../../src/node115-base/src/guards/ema.rs)
implement the same choice of factor and assertion edge even though its build
moves classification across the external call? The [earlier replay](../RE-001-node115-foundation-ema/README.md)
reported different code generation. [RE-012](../RE-012-exponential-sample-update-115/README.md)
described the native sequence. This replay checks both decoded selectors
against the same partition and follows their actual branches. Both issue
one exp(-q) even for a discarded result. With E denoting the returned value,
both select E for either zero and every positive finite quotient, including
subnormals. Both select 1 for all other encodings. For E selected, only an
ordered E <= 1 reaches the update. An unordered comparison takes the assertion
edge. When 1 is selected the return value cannot trigger that edge.

## Observations

- The [build provenance](../RE-002-build-provenance/provenance-115.json)
  DT_NEEDED list matches in order. Joining version requirements by provider,
  dynsym indices and RELA records gives five undefined libm functions with
  seven slots. exp and pow each have GLOB_DAT and JUMP_SLOT. log, log2 and
  llround have only JUMP_SLOT. The first four require GLIBC_2.29 and llround
  requires GLIBC_2.2.5. See [offline.txt](offline.txt) for every slot.
- The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
  has no Chrono version in its path and supplies no libm.so.6 source pin.
  The replay uses the existing locked node115-base Chrono 0.4.38 build.
  Multiple Chrono candidates share helper bodies. No local libm fork or
  exact glibc build can be established from the version requirements.
- The seed catalogue is empty. The FDE index entry 117276 led to the actual
  zR CIE and pcrel FDE at 0xfc4cd0. The 846 bytes at 0x5a72580 decode to
  203 instructions. Four direct caller sites are checked. No catalogue
  window overlapped this FDE at the reference revision.
- The six calls in instruction order agree by object symbol and native
  slot destination. The five local RELATIVE targets are checked against
  registered body hashes and labels. In particular 0x5a727a8 uses the exp
  GLOB_DAT at 0x64e0fc8, while 0x5a72832 uses 0x64e0fd0 pointing at the
  registered [local FMA wrapper](../RE-002-node115-libm-fma-dispatch/README.md).
  The object requests GOTPCREL for both. The diagnostic text also matches.
- Object size is 799 bytes with 13 relocations. Only 49 of 799 same-offset
  bytes agree, with 47 target bytes left over. For the two selector fragments
  separately, 87 of 133 and 52 of 73 paired bytes differ, each with one
  extra native byte. No masks or patches. The log contains the object hex,
  relocations and fragment differences. No byte registration candidate.

## Why the partition covers the quotient

The verifier starts at the scale division with its result abstracted as q.
It checks the sign-flip literal, the one literal, call-clobbered registers,
integer operations and branch destinations up to update or assertion entry.
The native bucket calculation precedes exp and survives in saved registers.
The object calculates it after exp. Floating comparison outcomes use a
symbolic E, so no host math implementation serves as an oracle.

Let U = 2^52 and M be the sign-cleared bit pattern. The unsigned bucket
((M - U) mod 2^64) >> 53 is 2047 below U, at most 1022 from U through
2047U - 1, and 1023 thereafter. The low 32-bit comparison loses no bits.
The unsigned predecessor of the original encoding is below U - 1 exactly
for encodings 1 through U - 1. The other integer branches inspect sign and
M == 0. Thus zero, subnormal, normal and exponent-all-ones per sign suffice.
Within each interval all decoded predicates are constant for fixed E comparison
outcome. The verifier checks both endpoints and both outcomes, including
the same branch trace within each interval. Each build yields 11 distinct
paths. This reasoning assumes ordinary returning calls and masked FP exceptions.

## Evidence

From the repository root on x86-64 Linux with Python 3.11 or later, run

```sh
p=research/work-items/RE-002-node115-dep-dynamic-libm-so-6-proof
make doctor
make verify
make reproduce
bash "$p/replay.sh" >work/libm-second.txt
cmp "$p/offline.txt" work/libm-second.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[replay.sh](replay.sh) builds the existing MIT probe and vendored dependency
offline with two jobs, Rust 1.95.0, ThinLTO and overflow checks. A default
release dependency build lacked bitcode for ThinLTO. The script enables it
for Cargo too. [verify.py](verify.py) checks the ELF and object without
executing either. It rejects a substituted JUMP_SLOT writer record, a cleared
low sign lane in object literal data and the actual FDE body truncated by one
byte. The repeated output matched. Doctor and reproduce passed. Verify passed
artifact and import checks then failed on the existing packet digest for
`src/node115-agent-erase-state/nonce.rs`. No shared files changed.

The tracker name and scale interpretation come from the existing reconstruction.
This proves the selector at the interface only. Timestamp admission, full
update equivalence, exact runtime exp rounding, dynamic interposition,
private build flags, unwind equivalence and link placement remain open.
Next compare the checked-date fallback and its three MAX data references
before attempting a whole-caller qualification. No gates changed.
