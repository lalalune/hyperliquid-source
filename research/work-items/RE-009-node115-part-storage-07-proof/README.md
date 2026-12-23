# RE-009 #3910 — replica count output on Linux x86-64 node #115

Storage worker part-storage-07. Source base `9ec5f780ecdb112366fdb99e1096568d990782c7`.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui

Proof of change: The [existing reader](../RE-012-node115-replica-end-height-source/README.md) counted LF bytes locally. That path cannot express a nonzero status or invalid stdout. The new Rust entry point `directory_end_height_with_output` shares selection and saturation with the regular reader. The fixture selects an empty file named 7, skips 8.lz4, and reaches 11 with supplied output `4 path`. Overflowing output fails before addition. A bad selected name suppresses the callback. The two path dependencies still provide listing admission and reverse component extraction. No new dependencies.

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0 (59807616e). All ten integration tests passed, including three new cases. The release probe exercises the same public parser over 1,112,064 valid Unicode scalars. The packet commit identifies the tested source edits against the base above.

Runtime logs: [Static export and Rust differential](offline.txt) and [test stdout with blank lines omitted](tests.txt). Run from repository root with work/ available.

```sh
p=research/work-items/RE-009-node115-part-storage-07-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-replica-end-height/Cargo.toml -- --test-threads=1
python3 "$p/verify.py" >work/s07-replay.txt
diff -u "$p/offline.txt" work/s07-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The verifier reads five .eh_frame records at the indexed VAs, checks CIE encoding and PC ranges, decodes each entire extent and checks selected branch destinations and fallthroughs. The export retains unmasked instruction bytes at selected sites and whole extent hashes. RIP slots resolve through R_X86_64_RELATIVE.

* 0x595bb9c calls 0x1500e50. The low-bit branch bypasses the add on failure. On success the add and carry-dependent move implement saturation with the all-ones default. The helper constructs wc and -l views and calls 0x1536720 via 0x64e0960.
* At 0x1536823 only zero reaches the validation call via 0x64dfca8. The success branch calls 0x150caf0. The [prior helper analysis](../RE-012-node115-startup-line-count/README.md) supplies the full UTF-8 and trimming interpretation. The Rust projection validates all stdout and takes the first nonempty token, which subsumes trimming.
* The helper tests mask 0x100003e00 for ASCII through space. Beyond ASCII it tests 0x1680 and 0x3000 directly and uses bits 0 and 1 of the table at 0x479266 for pages 0 and 0x20 respectively. For each scalar c, the Rust probe parses 7 followed by c and x. Only a separator can leave 7 as a valid first token. All 25 positives match the ELF-derived set. Flipping bit 1 at 0x479295 in a private table copy removes only U+202F and the comparison detects it.
* After optional plus, length 17 selects checked arithmetic. Multiply overflow branches to 0x1501212 where the current byte determines code 1 or 2. Addition carry falls through to code 2 immediately. Thus 1844674407370955162x and 18446744073709551616x differ. InvalidDigit and PosOverflow are inferred Rust meanings for these codes.

## Limits

The result is a semantic candidate for the count-output portion of 0x1500e50 and its caller. No compiled identity window, full CFG, helper closure, process execution, shell behavior, native error layout or gate is claimed. The scalar comparison uses a static projection of the observed dispatch. No captured code runs. The existing startup path retains local LF scanning. The new Error::LineCount variant may require downstream exhaustive matches to add an arm.
