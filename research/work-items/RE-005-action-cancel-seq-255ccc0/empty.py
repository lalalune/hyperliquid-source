from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
a=s.index('        tri!(',s.index('fn serialize_seq('))
b=s.index('            Ok(Compound::Map',a)
s=s[:a]+'''        let empty=len==Some(0);
        self.formatter.start_array(&mut *self.writer,empty).map_err(Error::io)?;
        if empty {
'''+s[b:]
k=s.index('    fn end_array<W>')
a=s.index('    ///', k+10)
s=s[:a]+'''    /// Open sequence and immediately close it if its length is known to be zero.
    #[inline(always)]
    fn start_array<W:?Sized+io::Write>(&mut self,w:&mut W,empty:bool)->io::Result<()>{
        self.begin_array(w)?;
        if empty { self.end_array(w)?; }
        Ok(())
    }

'''+s[a:]
a=s.index('    #[inline(always)]\n    fn end_array<W>',a)
s=s[:a]+'''    #[inline(always)]
    fn start_array<W:?Sized+io::Write>(&mut self,w:&mut W,empty:bool)->io::Result<()>{
        let parent=self.current_indent;
        self.current_indent+=1;
        self.has_value=false;
        w.write_all(b"[")?;
        if empty {
            self.current_indent=parent;
            w.write_all(b"]")?;
        }
        Ok(())
    }
'''+s[a:]
p.write_text(s)
