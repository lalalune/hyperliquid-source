# RE-002 · TCP stream and Arc cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Four complete transport FDEs now match all 406 bytes. The
archived compiler sections matched 323 before placement. The
[report](linked-comparison.json) retains the original RE-012
source offsets and digests, all predictions, alternative
placements and control hashes. The [image](linked-code.bin)
and [offline log](offline.log) use ascending FDE order.

## Method and limits

* Reuse the unchanged [RE-012 sections](../RE-012-node115-tcp-stream-polls/)
  and original compiler field lists. None of the old binding
  operands enter this reconstruction. No fresh Rust build is
  claimed. The upstream licenses and earlier negative results
  remain in effect.
* Withhold all four measured bodies. In the 64 KiB address block
  containing TcpStream drop, search the other FDEs for indirect
  call or jump operands. The only one with epoll_ctl and two close
  references identifies PollEvented drop. The only one combining
  both scheduler release slots of the thread-local destructor
  with two references to the scheduled IO release slot used by
  PollEvented identifies Registration cleanup. Compare the two
  candidates with the archived disjoint callee extents and hashes.
  Both callee code reconstructions still have length mismatches.
* From each counter getter take the three allocation requests in
  order. Compression requests 24, 24 and 24 bytes, Traffic asks
  for 24, 24 and 40. Match against the size immediate of each
  compiler Arc release, then invert ELF RELATIVE entries for
  its GOT slot. Normal cleanup releases all three fields.
  Unwind cleanup repeats the second and third. The 24-byte
  slot agrees with both getters' own unwind paths.
* Three separate bodies supply the sdallocx slot. The constructor
  supplies unwind and panic. The [verifier](verify.py) checks
  readelf FDEs, Capstone operands, GOT destinations and each
  original compiler field. Final comparisons have no masks.
  Shifting each of 22 fields by eight bytes changes 23 bytes.
  Swapping the callee or Arc slot at 13 sites changes 32 bytes.
  All 406 single-bit controls fail.

The local search and counter order are hypotheses selected on this
binary. No callee body receives credit from a caller match. Concrete
application types and whole-library equivalence remain unproven.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-tcp-release-link
base=5f3a620aa8837ece9d30030025775b801a8d5a7a
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/work-items/RE-012-node115-tcp-stream-polls \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
