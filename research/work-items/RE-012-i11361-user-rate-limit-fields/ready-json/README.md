# RE-012 #11361 · Does the guarded rate budget survive HTTP serialization?

Linux x86-64 #115, info-api / hl-node
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `364d01f2462f76f4ebb39d368e5d8cc17ac7beba`.
Static observation and offline Rust body comparison on constructed state.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0
on Linux x86-64

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/ready-json
python3 -B "$d/wire.py" | diff -u "$d/wire.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: 28/28 exact Rust JSON bodies, 28 target status 200 replies
with one header value application/json. Flipping one bit at each of
payload +6, +8, +16 and +24 independently breaks body equality in case 0.
Two offline release builds gave identical comparison logs. The dependency
global-constants emitted an unused read_aws_name_fallback import warning.

Proof of change: [ready-volume](../ready-volume) stopped at the four
arguments. The [earlier writer](../../RE-015-i3921-info-reply-bytes-115)
tested three separately constructed tuples. [wire.py](wire.py) rechecks
the sibling log and passes each observed 32-byte payload unchanged into
a fresh selector memory image with the checked tag 24. This is a manual
join at a verified layout boundary. ELF VA 0x2f00c42 subtracts two,
table entry 0x6425f0 selects 0x2f01378, and 0x2f01391 calls 0x2efe1a0.
Each run must reach the float writer at 0x2edf980.

Runtime logs: [wire.log](wire.log) gives source hashes, case index in
ready-volume order, payload hex, writer steps, status, header value and
raw JSON, followed by visited bytes within those three FDEs. Cases 24
and 26 have identical cumVlm text 184467440737095520.0 for totals
u64::MAX - 16 and u64::MAX but their caps differ by one. Computing the
cap from displayed volume would lose this distinction.

## Implementation and comparison

The probe builds the real src/info-api library with its locked offline
dependencies, compiles the complete unchanged hl-node user_rate_limit.rs
module and extracts the decimal function verbatim from spot_state.rs.
Inputs use the fixture sum and expected hit or miss counters. No JSON
normalization. The target interpreter uses the existing RE-015 allocator
and libc memory callbacks. No captured program runs.

## Results and limitations

Only the Rust body is compared. No Rust HTTP header equivalence, native
instruction identity, registry addition or gate requested. The projection
retains the sibling's synthetic clock, initialized defaults, fold and DEX
hooks. Engine::user_rate_limit_json supplies Main volume and zero reserve.
This leaves synchronized state, other request arms and operations open.
Next trace 0x2a8b0a0 into its volume sources to replace the fold fixture.
