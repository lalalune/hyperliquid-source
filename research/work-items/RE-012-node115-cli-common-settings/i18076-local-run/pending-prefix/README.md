# RE-001 #18076 | Does the runtime recognize the same next-switch boundary?

Node-runtime and hl-node, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 900ec0832db4f3a60caf47754635b55d7319cf95. Linked ELF VAs.

## Evidence

The parent tested parser outcomes on selected named switches. This
comparison isolates the actual predicate called behind the delivery
guard at src/hl-node/src/cli.rs:447. It compiles the unchanged item
from src/node-runtime/src/cli.rs with a temporary length-prefixed stdin
driver. No Cargo graph or cached rlib is needed. Only these source-built
probes execute. prefix.log records the item, instructions and results.

The scanner-settings replay checks the target digest, FDEs, tag-one
lookup and settings context. Use a matched captured option with mask
0x1000 clear and classifier local low byte zero. compare.py follows
decoded branches from 0x162ce0d through 0x162ce55 in the 0x162c890 FDE.
The projection tracks lengths, little-endian loads, low bytes and the
flags read by branches. The load of the token pointer is represented by
the input slice. No arithmetic flags from logical operations are read
before the next explicit test or comparison. All prefix loads must fit.

Lengths below two return zero. For two or more bytes a single leading
dash with a different second byte reaches the XOR at 0x162ce51. Two
dashes at length two take the SETE and AND route, while longer double
dash tokens reach the XOR via 0x162ce4f. Both return one. In ordinary
mode the caller separately tests exact length two and both dashes at
0x1631210..0x1631224, so the terminator is distinct from --dry-run.
This only describes tokens following a recognized pending option.
The delivery guard bypasses the predicate for local keys. Their absence
from the target declarations still prevents inferring a local policy.

## Reproduce

From repo root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
readelf 2.42 and rustc 1.95.0. The script invokes rustc --edition=2024
with -C opt-level=0 and 3 separately, reading source from stdin.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/pending-prefix
    mkdir -p work/i18076
    python3 -B "$p/compare.py" >work/i18076/prefix.log
    cmp "$p/prefix.log" work/i18076/prefix.log
    (cd "$p" && sha256sum -c manifest.sha256)

## Results and limitations

Each build agreed on 36,750/36,750 rows, 266 true. Inputs include the
empty string, 128 one-byte strings, all 18,304 valid two-byte strings,
each two-byte string extended by x, and 13 explicit examples including
repeats. NUL is a predicate control only. Three decoded immediate
mutations gave 130, 512 and 264 disagreements. Neither the input ELF
nor shared sources were modified. An initial driver type error was
fixed by iterating a borrowed slice. No whole-crate build, machine-code
match, registration or gate requested. The next decision belongs to
the controller on applying this behavior to delivery-only arguments.
