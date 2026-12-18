#[inline(never)]
pub fn markets(input: Vec<u32>, ex: &Ex, group: &usize) -> Result<BTreeSet<usize>, Error> {
    input
        .into_iter()
        .map(move |asset| {
            let context = ex;
            let g = *group;
            let Market::Perp(k) = unsafe { resolve(asset, &context.perp, &context.spot) }? else {
                return Err(Error::V372);
            };
            if k / 10000 != g {
                return Err(Error::V342);
            }
            Ok(k)
        })
        .collect()
}
fn main() {
    black_box(markets as *const ());
}
