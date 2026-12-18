# RE-002 #3929 · Hyper connector configuration at 0x2e7d610

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates dependency, foundation allocation. Reference 5db0e5d1a6.
Does the URL override map inferred in the
[connector analysis](../RE-002-i3929-hyper-fork-patch-emulation/)
also explain the [same-extent census](../RE-002-i3929-harness-same-extent-census/)
miss in get_host_port?

## Observations

ELF VAs [0x2e7d610, 0x2e7d9d4) span one complete .text FDE, 964 bytes.
Each unlinked compiler section contains one complete STT_FUNC. Both
versions with the map give identical function bytes in two target
directories. CFI instructions agree after removing trailing DW_CFA_nop
padding, with no LSDA on this FDE. The CIE and its placement remain open.

| Hyper | Config | cmp at +43 | Raw | Outside 37 relocations | Trace line |
| --- | --- | --- | ---: | ---: | ---: |
| 0.14.16 | published | 80 7e 50 00 | 821 | 815/816 | 277 |
| 0.14.29 | published | 80 7e 50 00 | 821 | 815/816 | 278 |
| 0.14.16 | tail or early map | 80 7e 70 00 | 822 | 816/816 | 279 |
| 0.14.29 | tail or early map | 80 7e 70 00 | 822 | 816/816 | 280 |
| #115 | observed | 80 7e 70 00 | | | 287 |

The independent boundary check is in the preceding FDE
[0x2e7c100, 0x2e7d609). At 0x2e7c141 the instruction 83 79 20 01
compares [rcx+0x20] to one. At 0x2e7c171, 48 8d 51 20 computes the
same field address. The map interpretation comes from the linked
connector analysis. The [p01 patch](../RE-002-i3929-p01-hyper-fork-client/)
also puts the map after recv_buffer_size. The layout check compiles
offset_of! assertions using the Config declarations. The early map,
before enforce_http, gives the same get_host_port bytes but places the
map at zero and fails the connector constraint. The retained tail
variant puts it at +0x20 and checks both offsets during the crate build.

The conditional at 0x2e7d63b reads [rsi+0x70] before comparing the
scheme to HTTP. Only byte +45 differs between each pair of objects.
Both published builds reproduce the prior candidate hash. A one-byte
target shift and a first-byte mutation fail. Only four-byte PC32,
PLT32 and GOTPCREL fields in the object RELA records are excluded.
No placed operands. One inline candidate is superseded, retaining the
earlier record. The second version and all helpers add zero windows.

At +901 the target Location at 0x645a1f8 points to
`z_forks/hyper-fork/src/client/connect/http.rs` at 0x448bd0, line 287,
column 5. The five callsite references resolve to 0x64f2ce0 and metadata
0x645a180, including a second copy of the path at 0x620afb, event name
at 0x620aa1 and module at 0x620ad8. The source path and line differ in
both probes. The two scheme constants, three URL error strings, trace
format and FieldSet failure text agree with the object data. See
records.json for the exact bytes and resolved ELF addresses. For an
object addend A, the symbol or GOT slot is field VA + signed rel32 - A.

Nine referenced helpers agree outside their own relocations, including
the format vtable method at 0x5d00090 and the dispatcher at 0x5d004c0.
The latter has a checked TLSGD to local-exec relaxation at +34 with its
paired PLT32 field at +42. The tracing enablement helper at 0x5cffdc0
is 413 bytes versus 409 compiled. The allocator and two error handlers
have verified FDE starts only. Nested references, full vtables, TLS
identity and the remainder of the tracing graph remain open.

## Reproduce

Use Linux x86-64, Python 3.12 with pyelftools 0.33, and fresh output
directories. Only compiler artifacts are read. Neither the probes nor
the captured binaries are run. Each existing harness uses release
opt-level 3, overflow checks, ThinLTO, jemalloc and Hyper client, server,
http1, http2, tcp and runtime. prepare.py verifies the MIT Hyper archive
against each lock and uses an extracted path dependency in both arms.
The only lock change removes that package's registry source and checksum
for the path build. The map arm adds an optional BTreeMap from String
to SocketAddr and initializes it to None. No connector behavior is added.

```sh
p=research/work-items/RE-002-hyper-config-map
for base in hyper-fork h2; do
  cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i3929-$base-tracing-log-census/harness/Cargo.toml --target x86_64-unknown-linux-gnu
done
python3 "$p/prepare.py"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for out in houta houtb hplainouta htailouta htailoutb; do
  variant=map
  case "$out" in hplain*) variant=plain ;; htail*) variant=tail ;; esac
  for ver in 16 29; do
    cargo +1.95.0 build --locked --offline --release --manifest-path "work/hcfg$ver$variant/Cargo.toml" --target-dir "work/$out"
  done
done
rustc +1.95.0 -Vv
python3 "$p/check.py"
python3 "$p/register.py"
make verify catalogue-check
```

Use check.py --write to regenerate and register.py --apply followed by
make catalogue to replace the original census comparison. An exploratory
run reused the positive build cache for the control and was discarded.
The controls above use a separate target directory.

## Inference and limits

The extra member suffices for the observed displacement. Other layouts
could do so too. These bytes cannot distinguish the tested versions,
uniquely identify a field type or establish override behavior, exact
source edits, node build flags or whole-ELF identity. No gate change.
Next compare the constructor at 0x2e7c100 to test map traversal and the
placement of the override argument.
