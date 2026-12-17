RE-007 node #115: risk question-book newtype deserializers (Outcome, SettledOutcome, Question)

Lane: risk (#3916). Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result: 3 complete FDE windows newly registered, all relocation-qualified (51 target bytes, 27 raw-equal,
24 relocation-field bytes, 0 non-relocation differences). None of the three extents was registered before
(checked against research/byte-windows.json and research/byte-windows/*.json).

| window | FDE | role |
|---|---|---|
| 0x3c04a00..0x3c04a11 | 17 B | Outcome as Deserialize, deserialize |
| 0x3c05340..0x3c05351 | 17 B | SettledOutcome as Deserialize, deserialize |
| 0x3c0bf40..0x3c0bf51 | 17 B | Question as Deserialize, deserialize |

Observations (offline.log):
- Each target body is: lea rdx,[rip+name]; mov ecx,len; jmp 0x2f48380. 0x2f48380 is the already registered
  rmp-serde 1.3.0 deserialize_newtype_struct monomorph (foundation window node115-w20-rmp-serde-a-2f48380).
- verify.py checks that the name operand of each window resolves to the literal Outcome (0x7bb1d0),
  SettledOutcome (0x7bb1d7) or Question (0x4596a8) and that the length immediate equals its length.
- The rebuild (src/node115-risk-newtype-de, serde 1.0.229 derive + rmp-serde 1.3.0, rustc 1.95.0, ThinLTO,
  offline, locked) emits three 17-byte bodies whose only differing bytes are the two rel32 fields; the
  captured fields select the string literal and 0x2f48380.
- CFI: built and target FDEs carry no rows beyond the CIE defaults (cfi.sh, cfi_compare.py).
- Callers (rel32): Outcome 3 sites, SettledOutcome 1, Question 3, in large FDEs at 0x30b07c0, 0x3171450,
  0x3296500, 0x33af520, 0x31aa0a0 (not analysed here).
- Negative controls (negatives.py): a serde rename to Outcomes (length 8) stops qualifying; a braced
  struct and a two-field tuple struct give 7-byte bodies (extent mismatch). verify.py adds 12 byte-level
  controls (flipped byte, shifted window, unmasked compare, name literal).

Inferences: the three types are serde newtype structs (tuple structs with one field) deserialized from
MessagePack via rmp-serde. Their names match the risk question-book types used by the registered
question-template, question-settle and question-add packets.

Unknowns: the inner field type is not constrained by these bytes (the visitor lives in 0x2f48380); u64 is a
stand-in. Three different visitor types share the single callee 0x2f48380 in the target, while the rebuild
emits three monomorphs; how the target came to one body (identical-code folding or one shared visitor) is
not established. Other newtype thunks of the same shape (Perp 0x38d2880, Token 0x421b1a0, BookOrderKey
0x4527360, Pdi 0x4527380, Spot 0x45274a0) are outside this packet.

Reproduce from the repo root: python3 research/work-items/RE-007-node115-risk-newtype-de/verify.py --rebuild --report,
then negatives.py and cfi.sh in the same directory; register.py registers the windows.
Nothing executes the captured node.
