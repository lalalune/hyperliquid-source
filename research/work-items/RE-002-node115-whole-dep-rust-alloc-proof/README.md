# RE-002 #3929 · Rust alloc call placement in Linux x86-64 node #115

Can short instruction contexts shared across alloc instantiations place external
calls even when the whole compiler template differs? On the registry at
`b7afab26968638c5f50e58fd5f8796fe725a398a`, 27 previously unequal complete
FDEs now compare exactly (2,191 bytes, 2,057 equal before, 134 gained).
These are replacement candidates for the coordinator. No new extent, family
ownership, shared registry edit or milestone is claimed.

## Evidence

- Change types: non-ui
- Test results: Static replay on Linux AMD64 with Python 3.12.3, Capstone 5.0.7,
  pyelftools 0.32, GNU ar 2.42 and rustc +1.95.0. The commands below reproduce
  the complete comparison and negative controls.
- Proof of change: [Candidate IDs and field plans](offline.log) include B-tree
  search at 0x35bdb30, Vec buffer release at 0x5967cb0, Arc drop at 0x5a8bd70
  and String display at 0x1531e10. Labels come from the existing registry.
  The RawVec error path is independently replayed below. Boxed and other
  monomorphizations have no blanket identity claim.
- Runtime logs: [Offline stdout](offline.log) from `python3 research/work-items/RE-002-node115-whole-dep-rust-alloc-proof/verify.py --trace`.
  Only static reads of `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Method and limits

The baseline Git tree supplies all 8,876 rust-alloc rows in the byte-window
shards. The generated seed catalogue has no inferred addresses. The verifier
checks indexed .text FDE starts, ranges and CIE back-pointers directly in
.eh_frame. For the 3,382 unequal source rows it reads the existing relocation
lists. Only zero four-byte fields with addend −4 at decoded E8/E9 PLT32 or
FF15/FF25 GOTPCREL calls or jumps are eligible. Linear decoding skips bodies
with undecodable bytes. For complete hits the verifier checks immediate
branch targets against local instruction boundaries or external FDE starts.
Indirect control flow and reachability are unresolved.

Donors are disjoint already raw-equal FDEs in the two dedicated rust-alloc
shards excluding source paths containing `peer`. They supply destinations from
linked source bytes. This inherits previous link assumptions. The comparison
does not require identical whole functions. The key keeps Capstone mnemonics,
registers and constants, replacing RIP addresses and hexadecimal branch
targets in context only. Try 3/3, 3/1, 1/3 and 2/2 preceding/following
instructions in order, clipping at edges. Accept the first unanimous key
with at least two distinct donor starts. All plans precede caller comparison.
The exploration included inspecting aggregate target slot frequencies.
This is an in-sample reconstruction experiment, with no statistical
independence assumption about earlier packets.

1,813 callers yield predictions. Of 8,276 fields, 8,022 agree and 254 fail.
The log groups failures by predicted and observed destination. In particular
188 calls predicted to 0x166d390 all miss. Even the _Unwind_Resume PLT
prediction has four misses. Retain every error and leave all other operands
unchanged. Only 27 callers pass unmasked whole-body equality. For each,
flipping one bit in each predicted target field separately fails equality
(38 controls). Candidate lines give ID, VA, size, gain and arrays of
[offset, ELF kind, predicted destination, two donor starts] in decimal.
Write signed LE32(destination − start − offset − 4) into the indicated
baseline source fields. No comparison masks. The optional trace adds caller
VA first and actual destination last to each array for all trials.

## Native and sysroot integration

All 2,469 predictions to four jemalloc slots agree (798 malloc, 1,617
sdallocx, 53 realloc and one mallocx). The RELATIVE addends resolve to four
complete FDEs rehashed against [the native source link](../RE-002-node115-jemalloc-source-link/README.md)
for tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7.
Redirecting the decoded malloc binding to the genuine sdallocx body fails.
These are field counts including partial callers. The native archive was
not rebuilt here.

The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
has no alloc-named vendor or fork directory. Its path sampling cannot exclude
a private fork. The ELF comment and alloc paths corroborate the
[build provenance](../RE-002-build-provenance/provenance-115.json) compiler
commit 59807616e1fa2540724bfbac14d7976d7e4a3860. The verifier replays the
published MIT/Apache-2.0 x86_64-unknown-linux-gnu liballoc rlib SHA-256
`74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368`.
Using prior [reserve dispatch placements](../RE-001-node115-reserve-growth/README.md)
and unique GOT slots, three symbol relocations reproduce both error FDEs
(21 + 19 bytes, no additional credit). At 0x141e264 zero RDI falls through
to capacity_overflow, nonzero branches to the call at 0x141e273. Its
handle_alloc_error callee dispatches through 0x64df6a8 to 0x5c827a0.
The new context test predicts 147 calls/jumps to the first handler and
738 to the second correctly. Original build flags, private hooks beyond
the tested boundary, unregistered code/data, full dependency graph and
runtime behavior remain open.

## Replay from repository root

Requires the baseline Git object, original packet inputs and indexed FDE TSV.

```sh
p=research/work-items/RE-002-node115-whole-dep-rust-alloc-proof
python3 "$p/verify.py" --check --trace
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify
```

The optional trace is written to ignored work/whole-alloc-fields.json.
