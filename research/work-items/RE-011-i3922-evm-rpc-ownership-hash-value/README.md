# RE-011 #3922: block-count hash value ownership and array probe ABI

Component: evm-rpc. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `da61cd38df364b2720c6ab6867c36709e5ba5b90`; fetched main:
`a3b36188d87ce1d2586de20425b261b58850664f`. Static observations and bounded
independent MIT Rust model, no captured execution, gate or identity claim.

## Gap and overlap

The prior count-map packet proves the named block-count hash visitor's ownership
but leaves its value helper open. Catalogue evm-rpc scope and empty seed-candidate
records were consulted. A repository-wide README search for `298e150|26944d0`
found only the prior count-map reference. Storage-selector-parse-boundary and
storage-read already cover the shared fixed hex decoder; this packet does not
claim its recovery again. New proof connects the count request to both concrete
value paths, establishes the byte layout, and resolves the array collector's
extra-element probe. Main was fetched once as required by the follow-up; the
precommit HEAD/main diff contains only the prior count-map packet.

## Observations (original ELF virtual addresses)

Exact `.eh_frame` FDE ranges, complete-body hashes and selected original bytes
are in observations.json. No next-start estimates or operand masks are used.
All bytes within these four FDEs decode linearly; this does not prove complete
reachable CFG or exception closure:

| Body | Half-open FDE range |
| --- | --- |
| count hash request visitor | 0x1ec4460–0x1ec4b75 |
| value reader | 0x298e150–0x298e7fe |
| array collector | 0x26944d0–0x2694614 |
| shared fixed hex decoder | 0x167a9c0–0x167abfb |

At 0x1ec47b5 the visitor calls 0x298e150 with output at rsp and reader in rsi.
A returned tag byte 1 takes the error branch. On success the visitor reads
bytes rsp+1 through rsp+32 and sets its separate presence state at rsp+0x2c.
The reader itself writes success tag 0 and exactly 32 payload bytes at output
+1..+32; its error pointer is at +8 with tag 1. These are internal observed
layouts, not declarations of stable Rust ABI or recovered type names.

The dispatch table at 0x600628 has 33 signed offsets relative to its base,
indexed by input byte minus '['. '[' selects 0x298e247 (array), '{' selects
0x298e4e2, and f/n/t select literal paths; remaining slots select 0x298e2f4.
The quote comparison at 0x298e1de selects 0x298e334. The array arm calls
0x26944d0 at 0x298e285 and then delimiter helper 0x1d77cf0 at 0x298e2b1.
A successful collector alone is therefore insufficient to establish successful
value parsing.

The string arm calls through slot 0x64e08f8 at 0x298e355. Its RELATIVE
relocation resolves to 0x5c56b60. It passes the resulting span to the fixed
hex decoder through slot 0x64e1e48 at 0x298e388, setting r8d=32. That RELATIVE
relocation resolves to 0x167a9c0, not the variable-width raw-transaction decoder.
Tag 3 from the hex decoder selects payload success; other tags reach error
conversion at 0x298e6b9. The checked prefix includes odd-length testing before
optional lowercase `0x` removal and the remaining half-length comparison to
r8. Complete string/escape grammar and SIMD/CPU dispatch are not re-proven here.

The 324-byte collector reveals a useful boundary distinction:

- Loop 0x2694500 calls lookahead 0x1dbe700, then byte reader 0x1df1480.
  Errors during these first 32 iterations propagate. Early end calls length
  helper 0x2697220 with the number read so far. Successful bytes are stored in
  order and the loop stops at 32 (0x2694540).
- After byte 32 it probes lookahead once more (0x269454e). If another element
  is indicated, it calls the byte reader again (0x2694568). A successful extra
  byte takes 0x26945f2 and passes length 33 to 0x2697220.
- A lookahead error or byte-reader error during this extra probe takes
  0x2694573, destroys/releases the local error, then reaches success at
  0x26945c3. End-of-sequence reaches that same success block directly.
  The first 32 bytes are copied unchanged. This is a local helper-result
  observation, not a claim that malformed JSON is accepted: the enclosing
  reader still calls 0x1d77cf0 and can fail.

## Independent comparison and reproduction

From repository root, Python 3 with Capstone 5.0.7 and pyelftools, rustc 1.95:

```sh
p=research/work-items/RE-011-i3922-evm-rpc-ownership-hash-value
python3 -B "$p/replay.py" --check
rustc --edition=2021 -C opt-level=2 "$p/probe.rs" -o work/worker43-hash-probe
work/worker43-hash-probe
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay authenticates the entire ELF, checks four actual FDE records and
body hashes, seven direct calls, two call slots and their real relocations,
all 33 table entries, selected basic blocks and output coverage. Forty controls
reject sibling helper substitutions, each mutated table entry, and five wrong
widths. Saved instruction windows retain original addresses/bytes, including
branches and return-tag operations. No target bytes are executed or transplanted.

probe.rs independently models the collector over scripted helper outcomes,
not JSON. Its 356 cases cover successful ordered bytes, each short length 0..31,
lookahead/value errors at every required byte, all 256 possible successful extra
bytes, and three distinct extra-probe outcomes. The model documents established
control flow; it is not a machine-code differential run. No Cargo dependencies,
compiled byte equality, Rust ABI equality, two-build identity or normalized
comparison is claimed.

## Validation and remaining scope

Exact checks and tool versions are in validation.txt. Doctor/verify/reproduce
logs are retained under ignored work/. An exploratory FDE query initially used
`eh_frame_records(b)[0]` (CIEs) as FDEs and raised TypeError; corrected to [1]
in the replay. No failed query is used as evidence. Full suite/catalogue checks
remain coordinator-owned. All authored changes are confined to this new packet.

Remaining: the byte reader's full numeric grammar, lookahead and closing-delimiter
error precedence, literal/type errors, recursive limits, string escape handling,
allocator/error conversion and unwind closure, and complete RPC positional/named
admission. The next bounded question is the enclosing delimiter helper's result
when the collector's extra probe discarded a local error. No full-component
coverage denominator or whole-node identity is supplied.
