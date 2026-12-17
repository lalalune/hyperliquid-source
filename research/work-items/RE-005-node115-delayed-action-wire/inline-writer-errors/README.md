# RE-005 #3912 DelayedAction inline writer first errors

Action-wire, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 6f6fb0cf60353e830d28d0a22280963251a9d633.
Static observations and independent MIT Rust. Change types: non-ui.

## Reproduce

From root with Python assertions enabled run
`bash research/work-items/RE-005-node115-delayed-action-wire/inline-writer-errors/test.sh`.
tests.log contains tool versions, source and lock hashes and offline runs
with the checkout prefix stripped. before.log records the missing method
on the base with the new integration test and --test inline_delayed.
The first draft incorrectly expected Noop framing to change with mode.
Both outer modes accept its map. The final corruption test removes its
last byte and checks for rejection with the original prefix untouched.

## Evidence

target.log gives raw ELF VA bytes of the 1228-byte FDE
[0x2755c50,0x275611c), direct helper extents and SHA-256. The low five
flag bits select named, human, frontend, expiry and address broadcaster.
The parent reads serializer +27 at 0x2755c67. It writes the user,
action and id keys inline. The call at 0x2755d56 passes record+16 and
the same serializer to 0x2bcbbf0. The id's two keys, frontend key and
expiry key use 0x25e8bf0. The last call to 0x282de90 owns the broadcaster
key. Stop rows give call VA, target, prefix length, string hex or
unsigned argument where applicable and returned 24 bytes.

probe.py uses the existing delayed verify.py static x86 model with
preallocated output, modeled allocation and copies. Each run replaces
one direct helper return. String errors travel in RAX/RDX and integer
errors through two output words. The caller adds the high-bit tag at
0x2755f11, 0x2755f22 or 0x2755f56. Other helpers supply the entire
triple, including the child error copied at 0x2755f83. This exercises
the caller's branches without assuming any helper actually fails for
these inputs. No captured execution.

## Results and limits

Previously encode only produced complete buffers. In src/action-wire
the same writer now drives encode and try_append. tests/inline_delayed.rs
decodes and replays 32/32 complete outputs and 288/288 first failures,
checking call identities, scalar arguments, counts, prefixes and errors.
All 32 truncated children rejected by local framing policy.
No compiled comparison, masks, relocation closure or gate claim.
The action is still pre-encoded. Next join the native governance writer
and trace failures inside the nested call.
