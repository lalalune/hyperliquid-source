# RE-002 #3929 · Distinguish the two std TLS destructor-list candidates

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0a96224d7a8d09fd708a0df0d47d0e73655601f1. Does one translation
per TLS section explain all nine std thread-locals in the
[panic counter probe](../RE-002-node115-elf-panic-tls/README.md)?

## Evidence

Change types: non-ui

Proof of change: The [initialization audit](../RE-002-i3929-release-lsda-tdata-audit/README.md)
found two qwords equal to eight at .tdata offsets 16 and 64.
The 32-byte DTORS initializer matches at both +0 and +48. The linked
probe places the one-byte channel waker DUMMY first, followed by seven
alignment bytes and DTORS. This 40-byte run has only one aligned match,
at +40. The first candidate would put DUMMY before the start of PT_TLS.

The [object comparisons](records.json) independently select +40.
In the Context::new FDE at 0x5c82fd0, the GOTTPOFF operand at +0xb2
names DUMMY. The relaxed instruction at 0x5c8307f forms RAX−4440 after
loading FS:0. The linux_like::register FDE at 0x5ca0d20 has nine
TPOFF32 fields naming DTORS. Removing each addend yields −4432.
Both offsets are relative to the thread pointer. The 4,480-byte block
starts at TP−4480 and .tbss starts at TP−1632. Addresses are ELF VAs.

| std symbol | Probe TLS offset | #115 TP offset | Size | Evidence |
| --- | ---: | ---: | ---: | --- |
| DUMMY | 0 | −4440 | 1 | Context::new |
| DTORS | 8 | −4432 | 32 | linux_like::register |
| OUTPUT_CAPTURE | 40 | −1152 | 16 | 0x5c9b500 |
| SPAWN_HOOKS | 56 | −1136 | 16 | 0x5c9ee90 |
| LOCAL_PANIC_COUNT | 72 | −1120 | 16 | 0x5c9b059 |
| KEYS | 88 | −1104 | 24 | inferred, RandomState |
| CONTEXT | 112 | −1080 | 16 | inferred, mpmc |
| CURRENT | 128 | −1064 | 8 | Context::new |
| ID | 136 | −1056 | 8 | Context::new |

[Replay](map_tls.py) validates 19 named fields across five complete
FDEs and translates each section separately. The inferred .tbss run
starts 480 bytes into .tbss and spans 104 bytes. Its order predicts
the two entries without named fields in the five witnesses.
Both 60-byte [RandomState witnesses](../RE-002-node115-clap-randomstate-tls-link/README.md)
at 0x1879450 and 0x1d92440 have −1104 in both operands. Ten complete
[mpmc Channel bodies](../RE-002-node115-rust-tls-runtime-census/README.md)
have 21 GOTTPOFF rewrites with −1080 and five with −4440. These
operands corroborate the positions. They cannot establish unique
variable names or private type identity on their own.

Test results: [Offline replay](offline.log) compares two probe builds
and exercises four tests including inconsistent displacements,
overlapping symbols, a changed initializer and the competing placement.

Runtime logs: [Command output](offline.log), Linux x86-64,
Python 3.12.3, pyelftools 0.33, Rust 1.95.0 (59807616e), ThinLTO.
Rust std excerpts retain MIT OR Apache-2.0 terms. No target execution.

## Replay from the repository root

```bash
set -eu
p=research/work-items/RE-002-node115-elf-panic-tls
v=research/work-items/RE-002-node115-elf-std-tls
(cd "$v" && sha256sum -c MANIFEST.sha256)
for name in first second; do
  out=work/elf-panic-$name
  mkdir -p "$out"
  rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=1 --out-dir "$out" "$p/probe.rs"
done
python3 -B "$v/map_tls.py" work/elf-panic-{first,second}
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_elf_std_tls_115.py
```

With no arguments the static replay reads records.json. Add --write to
the two-directory command to regenerate it. Comparisons use the saved
four-byte relocation fields plus register-preserving GOTTPOFF rewrites.
The report includes raw differences. This static placement gives no
new code credit or acceptance gate. The offset-zero initializer still
needs an owner. Next trace the TP−4480 references to its registration.
