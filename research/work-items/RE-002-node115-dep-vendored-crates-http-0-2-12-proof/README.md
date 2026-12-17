# RE-002 #3929 · URI scheme dispatch in node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed on `a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277`. Can the released http
0.2.12 parser explain the full linked body and its call from the versioned URI code?

## Observations

The vendor census registered 521/525 bytes at `0x2e552f0..0x2e554fd` with multiple
compatible versions. RE-002-node115-rust-http-parser-references located the
RIP target with a 16-byte preview. The fresh build here supplies the complete
256-byte section referenced by the parser's sole object relocation. Its contents
occur exactly once in .rodata at 0x61a261. For R_X86_64_PC32 at +260,
S + A - P = 0x61a261 - 4 - 0x2e553f4 gives bytes `69 4e 7c fd`.
The verifier derives placement by searching for the compiled data independently
of the instruction. All 525 bytes then agree without masks. No callee remains
in this leaf. This is a placement upgrade for coordinator review, with no
additional function or gate claimed.

The caller at 0x2e4f160 was previously associated with both 0.2.12 and 1.5.0
by RE-002-node115-thinlto-external-slots-link. Its E8 at 0x2e4f293 resolves to
the parser. The rebuilt Uri::from_shared references the same object symbol as
the rebuilt Scheme2::parse at caller field +308. Twelve bytes through the call
opcode and 19 after its displacement match, including the tag-3 branch.
The parser scans via the table at 0x2e55410, checks colon and two slashes,
and compares the index with 64 at 0x2e55435. Above 64 it stores 03 0a,
consistent with SchemeTooLong. The caller reads both bytes and tests tag 3.

Two caller LEAs reach RELATIVE records pointing to the versioned uri/mod.rs
at 0x438e6f. Position 332:12 indexes s[0] and 834:41 is the addition in
split_to(n + 3) in parse_full, which calls Scheme2::parse at line 825.
These tie the versioned path directly to this caller. The verifier also
rechecks the first path offset and occurrence count from RE-002-build-provenance
and reproduces RE-002-node115-vendor-inventory's nine files and 87 distinct
in-line coordinates. It decodes the two .eh_frame entries listed in
work/index/node-115-fde.tsv, checks direct jump boundaries and follows all
59 signed offsets of the caller's bounded indirect jump at 0x2e4f4fb.
This checks branch destinations, leaving reachability and exception flow open.

## Limits and replay

The build uses the unmodified MIT OR Apache-2.0 public http archive. The
other three pins are experimental inputs. Direct rustc 1.95.0 -O builds run
serially with 16 codegen units for http and std enabled for bytes and fnv.
The caller is 1872 bytes versus 1870 in #115. An exploratory build enabling
overflow checks throughout produced 1893 bytes. Neither qualifies the caller.
Other caller relocations, indirect calls, private hyper-fork integration,
production features, exact lockfile and possible local edits remain unresolved.
Shared parser code cannot distinguish all releases. No captured code was run.

From the repository root use Python 3.12, GNU ar and the versions in offline.log.
Stage the four public archives listed in inputs.sha256 under work/http-inputs
from a local cache or https://static.crates.io/crates/NAME/NAME-VERSION.crate.
The script verifies each hash before extraction. Temporary files stay under work/.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-http-0-2-12-proof
python3 -B "$p/verify.py" work/http-inputs > work/http.replay
diff -u "$p/offline.log" work/http.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log includes three one-bit controls on copies of real target inputs.
Changing the limit or PC32 fails linked comparison. Changing the tilde
entry prevents the compiled table from being located.
