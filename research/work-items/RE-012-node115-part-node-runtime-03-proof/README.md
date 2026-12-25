# RE-012 #3927 · Bootstrap worker dispatch and return

Worker part-node-runtime-03, node-runtime. Linux x86-64 node #115 only,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The tested parent revision, source hashes, versions and offline test results are in
[checks.txt](checks.txt). [offline.txt](offline.txt) contains raw ELF VA disassembly
and the comparison. All target access was static.

## Reconstruction gap

The dependency-free Cargo library plans ranges and advances consumed chunks.
Its separate progress.rs rlib imports that library and projects the refreshed
baseline comparison. The input-only driver exercises plan and the progress
driver consumes expected rows. Neither projection decides what the later
worker result does. The new public replay module in src/node115-bootstrap-range
keeps raw tags separate from FollowingChunk::Complete. The historical
RE-012-bootstrap-continuation-115 qualification pins an older lib.rs hash
(7ec10846… versus fabacff4… already on the reviewed base). Its frozen
qualification is not claimed here. No dependency or lockfile changes.

## Observed control flow

The catalogue assigns the crate to node-runtime. The seed list is empty.
The node-115-fde.tsv records agree with the signed PC-relative start and
size fields checked in .eh_frame. Capstone decodes the complete 28,357-byte
owner at 0x5a82670. Only the following paths are interpreted.

* The prior [baseline evidence](../RE-012-bootstrap-continuation-115/README.md)
  identifies the two incoming routes. Jumps at 0x5a885db and 0x5a88649
  converge at 0x5a842a9. At 0x5a84329 only R14B=0x44 tests the qword at
  frame+0x1c8. Zero skips the worker to 0x5a84478. A nonzero value stages
  +0x1e8/+0x1c8/+0x1d0 into +0x230/+0x238/+0x240 and zeros +0x450.
  The jump at 0x5a828cd enters at 0x5a84374 past that initialization.
  Call 0x5a8438a passes the staged input to 0x5a897e0.
* At 0x5a8438f the returned stack byte at +0x1420 replaces the incoming tag.
  Only here does 0x45 branch to 0x5a84537 before cleanup, storing 4 through
  the saved pointer and returning via AL=1 and outer byte 5. Pending is
  an interpretation of this route.
* For other results, the **post-call** byte +0x450 selects cleanup. Three
  calls 0x5a3c400 with frame+0x2b0. Zero performs ordered locked decrements
  through +0x238 then +0x240, calling via slots 0x64e4f98 and 0x64e4fa0
  respectively on zero results. Other values bypass both operations.
  At 0x5a84472 tag 0x44 falls through to clear three bytes and jump to
  0x5a8779e. Other tags join the payload path at 0x5a84490.

## Comparison and limits

Run from root with Python 3.12, pyelftools, Capstone 5.0.7 and Rust 1.95.0.

```sh
P=research/work-items/RE-012-node115-part-node-runtime-03-proof
S=src/node115-bootstrap-range
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/r3cargo cargo +1.95.0 test -j2 --locked --offline --manifest-path $S/Cargo.toml
rustc +1.95.0 --edition=2021 --crate-name=node115_bootstrap_range --crate-type=rlib $S/lib.rs -o work/libnode115_bootstrap_range.rlib
rustc +1.95.0 --edition=2021 --test $S/progress.rs --extern node115_bootstrap_range=work/libnode115_bootstrap_range.rlib -o work/r3progress
work/r3progress
python3 -B $P/verify.py >work/r3-replay.txt
cmp work/r3-replay.txt $P/offline.txt
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier builds an optimized rlib and independent input enumerator.
It walks decoded branches with selected register inputs, eliding moves,
assuming normal helper returns and stopping at the observed destinations.
Rows encode route, cleanup and forwarded tag. All 256 incoming tags use
four owner words including a high-only bit. Every returned byte is paired
with every state byte. These are scalar challenges without reachability
claims. Four count combinations check native call order separately.
Two in-memory immediate mutations change actual branch outcomes against
the unchanged Rust. No masks or captured execution.

The Rust describes cleanup selection only. It never owns or decrements
references. Payload bytes, indirect callee semantics, unwind, resume
reachability, worker effects and full bootstrap success remain open.
No compiler identity, registered byte window or gate claim.
