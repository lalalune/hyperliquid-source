import sys
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text()
i=s.index('    #[inline(never)]\n    fn serialize_tuple_variant')
j=s.index('        tri!',i)
k=s.index('\n    }',j)
s=s[:i]+s[i:j].replace('inline(never)','inline(always)')+"""        #[inline(never)]
        fn tuple<'s, W, F>(
            ser: &'s mut Serializer<W, F>,
            variant: &'static str,
            len: usize,
        ) -> Result<Compound<'s, W, F>>
        where
            W: io::Write,
            F: Formatter,
        {
"""+s[j:k].replace('self','ser')+'''
        }
        tuple(self, variant, len)'''+s[k:]
p.write_text(s)
