pub use bound::Temp;
use node115_base::curl::Prepared;
#[inline(never)]
pub fn consume(prepared: Prepared<Temp>) -> anyhow::Result<()> {
    prepared.wait_with(|spec| bound::wait(spec))
}
