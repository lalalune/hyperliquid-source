"""Build a small compiler probe from unchanged archive source fragments."""
from pathlib import Path
import hashlib
import sys

source = Path('src/node115-db/archive-block/index.rs')
data = source.read_bytes()
if hashlib.sha256(data).hexdigest() != 'f9797c722632b9d792958be134fe91d57ddff61eaf1702c499d687bd94887c0f':
    raise ValueError('archive source changed')
text = data.decode()
def take(start, after):
    begin = text.index(start)
    return text[begin:text.index(after,begin)]
# Table::lookup is a receiver-free function. Its two bodies work at module scope.
parts = ['#![forbid(unsafe_code)]\nuse serde::Deserialize;\n',
         take('#[derive(Debug, Clone, Copy','pub(crate) use table::Table;'),
         take('    #[inline(never)]\n    fn encoded_input','    impl Clone'),
         take('        #[inline]\n        fn lookup<','        #[inline]\n        fn lookup_u64<'),
         (Path(__file__).parent/'exercise.rs').read_text(encoding="utf-8")]
Path(sys.argv[1]).write_text('\n'.join(parts), encoding="utf-8")
