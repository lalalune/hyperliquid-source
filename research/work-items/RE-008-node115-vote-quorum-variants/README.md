# RE-008 / #3926: node #115 two further vote quorum checks (2 windows, 1,359 B)

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only. The node and
the harness are never run.

## Question

RE-010-node115-l1-shared-quorum-and-get-twins rebuilt Votes::quorum for other key types. Which instances do
the uncompared functions 0x28a9b70 and 0x28aa050 hold?

## Observations (offline.log)

- Both are complete .eh_frame FDEs that equal a whole harness function outside its relocation fields:
  1,279 of 1,279 non-relocation bytes, 2 distinct bodies.
- 0x28aa050: both maps have 96-byte rows (20-byte key, 72-byte signature). Its first rule call goes
  through the GOT to 0x4d3e1a0, registered as the consensus ValidatorStakes::has_quorum.
- 0x28a9b70: rows are bare 32-byte and 20-byte keys. Its second rule call goes through the GOT to
  0x14cf1d0 (1,302 B), not to the 511-byte share rule that the other instances call directly.
- In 0x28a9b70 the drop of the 20-byte key set stays out of line. The harness reproduces that only when the
  key is a type of its own. Making it the same type as Address gives a different function (third control).
- Every relocation is decoded in node 115 and compared with its harness meaning: GOT symbols, PLT stub
  names, panic Location line and column, and one function start per harness callee.
- The harness also builds 0x28a9db0, 0x28ae260 and 0x28ae690. Another packet registered those first, so they
  are not listed or credited here.

## Ownership

0x28aa050 is reached only from the consensus state machine (0x2e098e0, through 0x2cc00c0 and 0x28b1ab0) and is
registered to consensus. 0x28a9b70 belongs to the vote_global signature tracker and is registered to l1-shared
with its siblings.

## Inferred, not proven by these bytes

Type and method names. The rule functions are stand-ins whose bodies are not claimed. The harness is the
RE-010 probe plus the two new instances and their rule.

Reproduce: python3 -B research/work-items/RE-008-node115-vote-quorum-variants/verify.py --build
Controls: the same script with --controls.

Next: the tracker methods 0x28aeac0 and 0x28b2f10 (6,121 B each), which call 0x28a9db0.
