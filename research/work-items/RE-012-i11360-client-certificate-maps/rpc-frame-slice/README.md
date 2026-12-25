# RE-012 #11360 | B2 transport slice into ClientBlocks

Linux x86-64 node #115, network and serialization
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3826a149948af5be0eae5a58c514b2c1ebfb7802.

## Evidence

Change types: non-ui

Proof of change: The earlier blob-canonical-wire test supplied a slice directly.
Here the interpreted RPC frame poll supplies a vector and the actual caller
instructions select its slice. The first corrupt fixture from that packet ends
in ff. Vary the following in-frame bytes from zero through ten. Append a
separately framed empty ClientBlocks reply.

Test results: [offline.log](offline.log) records agreement with the two
locked Rust dev builds for 11 frames and 1,309 split positions including
unsplit input. Every second reply decoded separately. Inflating the vector
to include the following eight bytes changed 8/11 interpreted errors from
3/12 to 2/12. The other three already had eight trailing bytes or more.

Runtime logs: [vectors.tsv](vectors.tsv) retains wire pairs, native capacities,
read requests, RDX, returned error fields and inflated controls.
[native.txt](native.txt) contains half-open ELF VA FDE hashes and instruction
bytes for the poll call and visited caller path plus selected deeper sites.
The call at 0x5a6b78c targets 0x5ab4390. Replay resumes at 0x5a6b791 with
the poll triple copied into rsp+0x2a0 and pointer rebased into modeled
memory. 0x5a6b7fe loads the pointer and 0x5a6b806 loads length into R14.
0x5a6b8ad forwards R14 via RDX. Replay checks the slice again at
0x5aac7c0 under 0x58606f0 and 0x4e465a0, then reads the returned error
at 0x5a6b8ba. The immediate eight at 0x582127d explains the transition.

## Reproduce and limits

From repository root with Python 3.12.3 and rustc 1.95.0 (59807616e):

```sh
set -eo pipefail
p=research/work-items/RE-012-i11360-client-certificate-maps/rpc-frame-slice
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" | diff -u "$p/offline.log" -
```

The existing live-connection-wire and frame-reader-replay interpreters
model time, memory helpers, drops and input. Each native poll receives
one frame. Adjacent bytes are injected in the rebased buffer. Only Rust
receives the coalesced stream. Selector and cleanup state zero and a
20,000,000 limit are fixture inputs. No native process, sockets, active
scheduler, compiled identity, normalization, registration or gate.
Next distinguish decoded length from capacity on LZ4 input.
