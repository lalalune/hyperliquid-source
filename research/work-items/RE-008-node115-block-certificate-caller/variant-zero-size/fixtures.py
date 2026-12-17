"""Instrument a scratch copy of the checked-in Python oracle test."""
import hashlib, json
from pathlib import Path

base = Path(__file__).resolve().parent.parent
raw = (base/'fixtures.json').read_bytes()
print('fixtures.json',hashlib.sha256(raw).hexdigest())
cases = json.loads(raw)
source = Path('src/node115-certificate-caller/tests/independent.rs').read_text()
needle = '        assert_eq!(\n            serialize_variant_zero(&b),'
parts = source.split(needle)
assert len(parts) == len(cases)+1 == 19
result = parts[0]
for i,(case,tail) in enumerate(zip(cases,parts[1:])):
    encoded = case['encoded']
    assert encoded in tail and case['digest'] in tail
    n = len(bytes.fromhex(encoded))
    print(i, case['input']['parent']['kind'], n)
    result += f'        assert_eq!(node115_certificate_caller::variant_zero_size(&b), Some({n}));\n'
    result += needle + tail
Path('work/i3926-block.rs').write_text(result)
