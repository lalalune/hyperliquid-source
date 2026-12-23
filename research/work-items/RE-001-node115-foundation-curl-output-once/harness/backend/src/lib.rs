use bound::Temp;
use node115_base::curl::Prepared;

/// node 115 0x1535f10.
#[inline(never)]
pub fn output_once(prepared: Prepared<Temp>) -> anyhow::Result<String> {
    prepared.output_once(bound::read)
}
