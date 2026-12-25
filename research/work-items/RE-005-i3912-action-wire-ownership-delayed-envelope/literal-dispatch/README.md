# RE-005 #3912 DelayedAction unexpected literal dispatch

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on source and reference base e68f537747352fdb07f1e0320c902232a929017b.

## Reproduce

Run `bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/literal-dispatch/replay.sh`
from root with work/ present. See validation.txt for tool versions, input
hashes, locked offline default debug tests and raw static disassembly.
Only independent Rust runs. The ELF is read as data.

## Evidence

DelayedAction call VA 0x1f5be96 leads to FDE [0x1d76fd0,0x1d772d7).
The signed table at 0x5cf158 indexes bytes 91 through 123. Entries for
f, t and n reach 0x1d77018, 0x1d77117 and 0x1d7718b. Each compare
advances the cursor, exhaustion branches to code 5, mismatch to 9
(both call 0x1d77b20). Success constructs words 0 and 256 or byte 7
before the indirect call via 0x64e0900. Boolean and null meanings
are inferred from spelling. There is no separator check. Unknown
starters reach code 10 at 0x1d772a8. Outer framing intercepts
whitespace and openers before this helper.

## Implementation and comparison

Previously src/node115-signed-action-four-field/src/delayed_json.rs
returned only a byte. New read_detailed projects the first error while
preserving read_envelope for dispatch-only callers. The static model
extracts table offsets, literal operands, tags and syntax codes. Tests
include all first bytes, each nonempty prefix, each possible replacement
after the initial and all one-byte suffixes with leading whitespace.
Counts include duplicate controls. At depth one 3597/3597 agreed.
Flipping code 9 changed 2550 results. Rust tests rose from 58 to 59.
Sibling container-depth replay also passed 65536/65536.

## Limitations

String and number calls stop at dispatch. Formatting, cursor after
failure, indirect target closure, ABI and linked bytes remain open.
No masks, two-build comparison, window registration or gate requested.
Next resolve digit accumulation and sign selection in 0x1d76380.
