// MIT. Plain storage only. Model whether a call can change the source.
type Tail = [u64; 14];

#[cfg(shared)]
type Input<'a> = &'a Tail;
#[cfg(exclusive)]
type Input<'a> = &'a mut Tail;

#[unsafe(no_mangle)]
pub fn snapshot(to: &mut Tail, from: Input<'_>, visit: fn(Input<'_>)) {
    let saved = *from;
    visit(from);
    *to = saved;
}
