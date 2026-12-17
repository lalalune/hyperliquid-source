"""Build one Rust crate from the two reviewed independent projections."""
from pathlib import Path
import sys
here = Path(__file__).resolve().parent
work = Path(sys.argv[1])
work.mkdir(exist_ok=True, parents=True)
owner = (here.parent/'start-stores/start.rs').read_text()
writer = (here.parent/'wide-writer/writer.rs').read_text()
writer = writer[writer.index('use std::mem'):writer.index('#[cfg(test)]')]
writer = writer.replace('#[no_mangle]\npub fn describe', '#[inline(never)]\nfn describe')
owner = owner[:owner.index("fn millis")] + (here/"millis.rs").read_text() + owner[owner.index("#[no_mangle]"):]
# Keep the release hook for the whole event. It owns exactly one detail.
owner = owner.replace('pub context: usize', "pub context: &'a Context")
owner = owner.replace('detail: [Slot<u64>; 15]', 'detail: std::mem::ManuallyDrop<Output>')
owner = owner.replace('unsafe { describe(&order, context) }',
    'std::mem::ManuallyDrop::new(describe(unsafe { &*std::ptr::from_ref(&order).cast::<Input>() }, context))')
owner = owner.replace('include!("../start-local/cases.rs");','include!("cases.rs");')
for first, last in [('            #[link_name = "boundary_describe"]','            #[link_name = "boundary_release"]'),
                    ('    pub(super) unsafe fn describe','    pub(super) unsafe fn release')]:
    owner = owner[:owner.index(first)] + owner[owner.index(last):]
writer = writer.replace('    fn release(', '    #[link_name = "release"]\n    fn free_name(').replace('unsafe { release(', 'unsafe { free_name(')
writer = writer.replace('    fn resolve(', '    #[link_name = "resolve"]\n    fn resolve_name(').replace('unsafe { resolve(', 'unsafe { resolve_name(')
(work/'joined.rs').write_text(owner + writer + (here/'layout.rs').read_text())
# Reuse the frozen calendar cases only in test builds.
calendar = (here.parent/'start-local/cases.rs').read_text()
calendar = calendar[calendar.index('#[path ='):].replace(
    '../../../../src/node115-packed-millis/lib.rs',
    str(Path('src/node115-packed-millis/lib.rs').resolve()))
(work/'cases.rs').write_text((here/'cases.rs').read_text() + calendar)
