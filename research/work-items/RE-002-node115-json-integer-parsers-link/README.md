# RE-002 · Short and long JSON integers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Use the locked [Wave 2](../RE-002-node115-zforks-wave2-byte-matches/)
and [Wave 3](../RE-002-node115-zforks-wave3-byte-matches/) probes to
rebuild three distinct integer bodies at eight existing addresses.
Check each original compiler slice and relocation geometry. The
[std-vendor census](../RE-002-node115-thinlto-std-vendor-census/)
also contains the same 979-byte input.

| FDE starts | Method | Each |
| --- | --- | ---: |
| 0x1575d40, 0x1700040, 0x4779d90 | parse_integer, two tail branches | 391 |
| 0x1d761f0, 0x1d76380, 0x3ef2440, 0x5259a00 | parse_integer, one call | 390 |
| 0x2f1abd0 | parse_long_integer | 979 |

## Placement

Exclude all eight [code intervals](windows.json) before inspecting
the 22 disjoint witnesses in the [comparison](linked-comparison.json).
The earlier numeric-alias and lookahead comparisons used integer
witnesses. This replay uses none of their placements.

* Six 775-byte lookahead callers and one 833-byte caller branch twice to
  their respective integer parsers. Match seven 834-byte number
  parsers within 2 KiB before these callees. Each lookahead and
  number pair agrees on both its peek_error and error calls. These
  distinguish the two adjacent 390-byte methods.
* Require consecutive GOT slots for decimal overflow, long integers
  and exponent overflow. Identify the primary slots by [three complete
  numeric helpers](../RE-002-node115-json-numeric-link/). Reconstruct
  the secondary decimal and exponent overflow helpers, plus their
  local exponent parser, directly from the rebuilt objects. Their
  unique GOT addresses bracket the second long-integer slot. Verify
  its FDE between the aligned exponent and decimal methods. The nearby
  102-byte peek_error shares three direct edges with the 71-byte error.
* Recover four numerical constants, the 309-element table of powers
  of ten, local panic sites and arithmetic references independently
  from the external number methods. Check the long method's seven
  adjacent source-location records against compiler line and column.
  For the short methods the external de.rs records place the integer
  location at line 497 column 43. Wave 3 emits line 491 column 43.
  This source discrepancy is retained for all three 391-byte bodies.

Four of the short methods admit two identical compiler candidates.
All three probe builds reproduce the long body. Preserve alternative
symbols and destinations. The target compiler's original crate
version and type choices remain unresolved. The reader-specific
placements concern individual monomorphizations, without a claim
that a single linked copy of the probe explains every call.

## Checks

The unlinked inputs agree on 3,452 bytes. After 27 PLT32, 22 GOTPCREL
and 20 PC32 placements, **3,712 of 3,712 bytes** agree without masks.
The eight CIE and FDE comparisons also pass. None has an LSDA.

At 0x2f1abd0 the original 885 matches increased to 909 in the
[external slots](../RE-002-node115-thinlto-external-slots-link/)
and 925 in the [constant references](../RE-002-node115-thinlto-constant-references/).
After all eight placements are fixed, regenerate both partials from
the raw compiler input. Verify their full byte strings, six original
references and four added literal addresses. The final comparison
preserves those ten bindings and supplies the remaining fourteen.

A one-byte start shift fails for each method. Mutating one bit at each
input byte fails or invalidates a relocation. Moving each destination
by eight produces 70 differing bytes in 69 trials. All 1,031 alternate
binding trials fail with 3,470 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with cached dependencies.
The system headers caused three OpenSSL type errors on the Wave 3
probe. Set `OPENSSL_DIR` to the cached 3.6.5 tree prepared in the
[external slots recipe](../RE-002-node115-thinlto-external-slots-link/).

```sh
set -e
p=research/work-items/RE-002-node115-json-integer-parsers-link
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained probe objects
and separate fresh builds. Neither the probes nor the captured node
was run. Complete serde_json, linked data, dynamic-library and
whole-ELF equivalence remain open.
