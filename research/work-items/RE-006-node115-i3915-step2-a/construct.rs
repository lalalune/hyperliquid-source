#[inline(never)]
fn build<const OWNER: u8>(c: &Context, side: Side) -> Record {
    let user = match side {
        Side::Bid => c.users[0],
        Side::Ask => c.users[1],
    };
    let house = c.house;
    let asset = *c.asset;
    let before = unsafe { position(house, user, asset) };
    let (oid, extra, client, builder, priority) = if c.maker.side == side {
        let client = c.maker.client;
        (c.maker.oid, None, client, c.maker.builder.clone(), None)
    } else {
        let priority = c.priority.map(|bid| {
            match charge::<OWNER>(bid, *c.asset, *c.price, *c.size, c.exchange) {
                Ok(v) => v,
                Err(e) => {
                    drop(e);
                    0
                }
            }
        });
        (*c.oid, *c.extra, *c.client, c.builder.clone(), priority)
    };
    Record {
        user,
        before: Some(before),
        oid,
        extra,
        client,
        builder,
        state: None,
        priority,
    }
}
#[inline(never)]
fn pair<const OWNER: u8>(c: &Context) -> [Record; 2] {
    [build::<OWNER>(c, Side::Bid), build::<OWNER>(c, Side::Ask)]
}
