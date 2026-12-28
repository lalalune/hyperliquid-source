# RE-001 #3906 | Which address does the caller keep?

Foundation, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [implementation](../../../src/node115-base/src/address_lookup.rs)
takes supplied reader results. It performs no command, network or file
I/O of its own. The captured executable was read statically. Addresses
below are ELF virtual addresses. The first base tests used
ff3936bc1eeea5fa5aadc2a67e3d2a8f14add977 with the implementation.
The compile-only comparison and repeat used
73a80c379a04b3facde68482359ea625e48d5e38 and
f8d1c2ee06ae89d300eb4e12a8e502d1ba1453dd with this change.

## Reader handoff and cleanup

The replay checks the FDE at `0x1562670..0x1563a5c` against all 928
instructions of the [earlier disassembly](../RE-014-host-ip-gates-115/owners.capstone.tsv).
The earlier work left the meaning of the override result and its cleanup open.

The local command output comes from `0x1536720` via slot `0x64e0960`.
At `0x1562726..0x156272f` a failed read substitutes the three bytes
`4e 2f 41` (N/A). The success arm keeps the supplied text. The path
formatter then uses the string at configuration offset 24 and the literal
`/override_public_ip_address`.

The call at `0x15627e2` supplies result storage at stack offset 536 to the
[trimmed file reader](../RE-001-node115-foundation-file-read/) via
`0x64e09d8`. Its call at `0x150235f` trims Unicode whitespace. At
`0x15023a0..0x15023b1` empty success writes capacity 0, pointer 1 and
length 0. The error arm at `0x15023d6..0x15023f2` writes an error pointer
at offset 8 and the high bit alone in the first word. At `0x15627f2`
only the error word falls through to querying. Every success, even an
empty or non-IP string, takes the warning path and jumps to the joint
return at `0x1563690`.

The error object remains at stack offset 392 during the queries. Both
normal disposal at `0x1563683` and exception cleanup at `0x15639e7`
load this object and call its indirect destructor. The override success
path instead holds the text at offset 80. On warning failure its cleanup
at `0x15638f8` frees the allocation only for nonzero capacity. The
[observed landing offsets](observed.json) distinguish failure while
reading, printing, querying, writing, loading and reporting.

## Endpoint agreement

The array at `0x1562899..0x15628ea` contains three names in order.
Each iteration prepares a request at `0x1562b3a` and, on success,
uses the [single-attempt reader](../RE-001-node115-foundation-curl-output-once/)
at `0x1562b84`. The [input contract](../../../src/node115-base/src/listing.rs)
is already trimmed text. The selector does no additional trimming.

The length test at `0x1562bf5` admits at most 15 bytes. The caller
requires both successful parsing at `0x167ccb0` and zero remaining bytes.
It compares the original text as the key. The tree accesses use 24-byte
key and value strides, a value base of 272 and 16-byte endpoint slices.
The push at `0x1562a90..0x1562aa8` precedes a saturating increment.
The inferred Rust type is an ordered map from owned text to endpoint
vectors. Three valid responses need at most three keys.

| Test in #115 | Meaning |
| --- | --- |
| `0x156301e` compares the word at stack offset 296 with 1 | Report disagreement for any distinct-key count other than one, including zero. |
| `0x1563083` compares the word at offset 248 with 2 | Report insufficient replies for fewer than two valid responses. |
| `0x156319e` and `0x156334b` compare the vector length at value offset 16 with 1 | Only a key with at least two votes reaches the writer. |

The first two diagnostics are independent. A two-to-one split prints
the disagreement and still writes the matching address. Two distinct
replies and a failure also print disagreement but use the cache.
With no valid replies both diagnostics precede the cache read.

## Cache and consumers

The typed writer at `0x15047a0` receives the selected string and
`<cham_dir>/last_known_public_ip.json`. Its error reaches the unwrap
at `base/src/u.rs:507:41`. If no group qualified, the branch at
`0x1563431` permits the [typed string read](../RE-001-node115-read-typed-string/)
at line 512. On success the caller copies the decoded string unchanged
and reports it with Debug formatting. The adapter at `0x14ce8e0` loads
`0x1500860`, which reaches the string Debug formatter through `0x64df700`.
A read failure leaves N/A and reports the error. Both reports reach
`0x150b310` with different source locations, lines 515 and 518.

The return writes local text at offset 0 and public text at offset 24.
The configuration path at `0x150b084` and the [IPv4 attempt](../RE-001-node115-ipv4-attempt-26d4570/)
at `0x26d4583` both call through `0x64e0b48`. The latter frees the first
string and independently validates the second. That consumer can reject
an override that this producer accepts.

## Implementation and comparison

The [build](build.sh) uses rustc 1.95.0, ThinLTO, checked overflow,
the existing locked base and global-constants crates, and no node
execution. Two fresh builds reproduce the [raw compiler records](records.json)
and the [compressed synthetic trace](trace.jsonl.xz). The probe retains
the real override reader, request preparation and IPv4 parser. It uses
stand-ins for process output, typed cache I/O and critical reporting.
Its linker is disabled. Only the separate synthetic matrix runs.

| Function | Compiler bytes | #115 bytes | Code after placement | Unwind |
| --- | ---: | ---: | --- | --- |
| Address lookup | 4,726 | 5,100 | Different length | Range, CFA and LSDA differ |
| Override reader | 252 | 252 | Equal | Equal |
| IPv4 parser | 978 | 978 | Equal | Equal |
| Limited Display | 120 | 120 | Equal | CFA padding differs |
| Limited Debug | 120 | 120 | Equal | Equal |

The four helpers share 19 PC-relative fields in total. Placement uses
each field's actual offset, kind and addend with no byte masks. The
compiler symbol comparison strips a trailing LLVM import suffix only
for reference names. The display unwind padding difference remains a
negative result. The 1,470 helper bytes were previously registered.
This packet claims no new byte coverage or progress gate.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) include 323 default and 340 feature-enabled base tests, two probe builds and seven corruption tests. Repository verification stops at an unrelated EVM RPC digest mismatch.
- Proof of change: [Rust controls](../../../src/node115-base/tests/address_lookup.rs) cover write failure, empty overrides, split votes, fallback and the prior parser. [Replay controls](../../../tests/test_foundation_address_lookup_115.py) perturb thresholds, slots, error layout, landing offsets, helper records and events.
- Runtime logs: [Synthetic trace](trace.jsonl.xz) and [comparison results](observed.json) record 3,078 runs. These are offline results from the reconstructed Rust, checked against a separate interpretation of #115.

## Reproduce

Run from the repository root with cached dependencies.

```sh
packet=research/work-items/RE-001-i3906-address-lookup
out=$(mktemp -d)
make doctor
make verify
make reproduce
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
for build in a b; do
    bash "$packet/build.sh" "$out/$build"
    python3 -B "$packet/replay.py" --objects "$out/$build"
done
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_address_lookup_115.py
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The original syntax, full caller identity, service behavior and global
initialization remain open. The next compiler question is why the probe
calls the map entry default helper out of line where #115 inlines it.
