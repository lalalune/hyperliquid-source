#[inline(never)]
fn set_pair<A>(
    selector: Option<Unval<String>>,
    exchange: &mut Exchange<A>,
    values: (u64, u64),
) -> Result<(), DispatchError> {
    if let Some(raw) = selector {
        let name = raw.validate()?;
        let row = exchange.perp_dexs.get_mut_by_name(&name)?;
        if row.opt_name.is_none() {
            return Err(DispatchError::Err156);
        }
        row.f488_pair = values;
    } else {
        exchange.f41c0_pair = values;
        for row in &mut exchange.perp_dexs.0 {
            if row.opt_name.is_some() {
                let (a, b) = row.f488_pair;
                row.f488_pair = (values.0.max(a), values.1.max(b));
            }
        }
    }
    Ok(())
}
#[inline(never)]
pub fn apply_pair<A>(
    selector: Option<Unval<String>>,
    exchange: &mut Exchange<A>,
    values: (u64, u64),
) -> Result<(), DispatchError> {
    set_pair(selector, exchange, values)
}
