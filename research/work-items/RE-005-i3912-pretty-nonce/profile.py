from pathlib import Path
import sys, hashlib
p=Path(sys.argv[1])/'ser.rs'
assert hashlib.sha256(p.read_bytes()).hexdigest()=='42f2fb3213c240b4ffb39580c5577f210fac438b7b47f05fb3bde95b8b7826a4'
assert sys.argv[2] in ('ordinary','rawfirst')
if sys.argv[2]=='rawfirst': sys.exit(0)
s=p.read_text()
i=s.index('        if matches!(self, Compound::RawValue')
j=s.index('    #[inline',i)
s=s[:i]+'''        if matches!(self, Compound::Map { .. }) {
            return ser::SerializeMap::serialize_entry(self, key, value);
        }
        if key != crate::raw::TOKEN { return Err(invalid_raw_value()) }
        let Compound::RawValue {ser,..}=self else {unreachable!()};
        value.serialize(RawValueStrEmitter(ser))
    }

'''+s[j:]
p.write_text(s)
