use bound::Temp;
use node115_base::curl::Prepared;
#[inline(never)]
pub fn output(prepared: Prepared<Temp>, name: &str) -> anyhow::Result<String> {
    prepared.output_with(name, bound::read)
}
