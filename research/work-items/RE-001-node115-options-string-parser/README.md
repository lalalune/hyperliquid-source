# RE-001: node #115's options-string parser keeps a whitespace-only key

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: dependencies (the RocksDB options code linked into the node). Addresses are virtual addresses. Issue #3929, found while reviewing
#11230.

## Question

What does the map parser `0x60c1190` do with a key or value that is only whitespace, such as `a=1; =2`?

## Observations

- The parser trims the key with `0x61d11f0` at `0x60c13e1`, then returns "Empty key found" only if the trimmed length is zero
  (`0x60c1404`, `0x60c140a`).
- The trim does not empty whitespace. Its front scan leaves the loop when the index reaches the last character (`0x61d1242`, `jb`
  at `0x61d1245`), whatever that character is, and its back scan stops where the two meet (`0x61d1251`). It returns "" only for "".
  Text that is all whitespace keeps its **last character**.
- So `a=1; =2` parses with code 0 and the entries `a` = `1` and `" "` = `2`. `a=1;=2` is the input that gives "Empty key found".
- A string of only spaces becomes one space, has no `=`, and gives "Mismatched key value pair, '=' expected".
- The value tokenizer `0x60b97f0` skips leading whitespace first. A value that starts with `{` runs to its matching brace, so a `;`
  inside it does not end it. It has two errors of its own, for unbalanced braces and for text after the closing brace.
- Entries stored before an error stay in the map that was passed in. The two callers modeled here destroy that map.

## Corrections

| Model in `tools/` | Disagreements before | After |
| --- | ---: | ---: |
| `parse_then_apply_wrapper_115.py` | 259 | 0 |
| `options_map_host_e510_115.py` | 259 | 0 |
| `registry_find_115.py`, `registry_find_sibling_115.py`, `find_family_hosts_115.py`, `find_family_merge_115.py` | 61 each | 0 |

The first two refused whitespace-only keys (`df94708a4f`, and `6d454c496e` from #11230), split braced values at `;`, and used Python's
`strip()`, which also removes characters `isspace()` does not. They now call `tools/options_string_parser_115.py`. The other four
returned "" from their trim. The tests that asserted the refusal now assert the target's result. The "before" counts come from the
first run of `verify.py`, on main at `6d454c496e`. The last four models were compared only on inputs shorter than 24 characters.

## Method

`verify.py` interprets the parser, trim, tokenizer and two move helpers from the ELF bytes with `tools/x86_115.py`; the node is never
executed. It runs 8,474 inputs: every string of up to four characters over space, tab, `a`, `=`, `;`, `{` and `}`, and seeded longer
ones. `verification.json` holds the counts, body hashes, a digest of all rows and the example rows.

```sh
python3 research/work-items/RE-001-node115-options-string-parser/verify.py
python3 -B -m pytest -q tests/test_node115_options_string_parser.py
```

## Negative controls

- Changing the `jb` at `0x61d1245` to `jbe` makes all 30 whitespace-only inputs trim to "" and changes no other input, so the replay does
  see the branch that decides this.
- The refusing rule, run as the same parser with a trim that empties whitespace, disagrees with the target on 87 inputs.

## Limits

- `isspace` is served with the C locale's six characters. The libc and libstdc++ imports, the map's `operator[]` (`0x60c0e90`) and the
  Status constructor (`0x61cf670`) are hooks, so their own code is not checked here.
- Status subcode and severity are asserted only as the constructor's arguments allow: subcode 0 and an empty second message.
- No byte window or acceptance gate changes.

Next step: `optiontypeinfo_type2122_arm_115.py` still rejects whitespace and nested braces; it could call the same parser.
