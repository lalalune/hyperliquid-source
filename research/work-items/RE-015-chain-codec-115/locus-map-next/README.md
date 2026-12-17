# RE-015 #3909 Locus map continuation after chn

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3858e2c33d082ba46dcc6d883129d9d7e967920a.

## Reproduce

From repository root with Rust 1.95.0, Python 3.12, Capstone 5 and binutils

```sh
q=research/work-items/RE-015-chain-codec-115/locus-map-next
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log includes tool versions, input hashes, raw ELF VA instructions
and FDE bounds. Both chn stores jump back at 0x1f7ef86 and 0x4113783 to
calls at 0x1f7e2c8 and 0x4112ae8. The first flag at stack +0x48 starts
set. The 355-byte functions at 0x1db9350 and 0x3f479f0 clear it only
after excluding EOF and the end brace. On later entries a comma leads
to a second whitespace loop. The quote remains unread. Scanner errors
land in the same discriminant-2 result as locus-chain-exit and use the
locus-finish closing scan. Only selected caller paths were examined.

## Implementation and comparison

Previously the Rust caller stopped at a decoded value. Independent MIT
next_map_key in src/node115-chain-name-codec/src/locus.rs now handles
initial and subsequent entry boundaries and finalizes scanner errors.
The static oracle reads masks, token tests and diagnostics from each
scanner. Both states × four prefixes × 257 suffixes × two sites matched
(4,112). Mutating each of six outcome fields failed. An initial test
passed a key opening quote to the existing post-key reader and got code
6. The fixture now advances over the known key before that call.

31 Rust tests, fmt, Clippy, repeated optimized builds and prior caller
checks passed. Both 558-byte field visitors still match raw. No new
registration or gate requested. Both scanners already have foundation
dependency entries. No target execution, full caller comparison, unwind,
allocation or ABI closure. Next connect quoted field decoding to the
duplicate guard and required-field exits.
