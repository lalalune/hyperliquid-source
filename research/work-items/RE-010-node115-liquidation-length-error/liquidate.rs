fn liquidate(req: &Request, ctx: &Context) -> Out {
    let mut groups = BTreeSet::new();
    match req {
        Request::Isolated(id) => match asset_46aac00(*id, &ctx.dexes, &ctx.spot)? {
            Asset::Spot(_) => {
                std::hint::cold_path();
                return Err(L1Err::Spot);
            }
            Asset::Perp(n) => {
                groups.insert(n / 10000);
            }
        },
        Request::Cross(None) => {}
        Request::Cross(Some(rows)) => {
            let rows = if (match rows {
                l1_map::L1Map::Ring(q) => q.len(),
                l1_map::L1Map::Tree(m) => m.len(),
            }) > 10000
            {
                Err(L1Err::TooMany)
            } else {
                Ok(rows)
            }?;

            for (_, assets) in rows.iter() {
                #[inline(always)]
                fn validate_assets(assets: &BTreeSet<u32>) -> Result<&BTreeSet<u32>, L1Err> {
                    let mut v = Ok(assets);
                    if assets.len() > 10000 {
                        v = {
                            std::hint::cold_path();
                            Err(L1Err::TooMany)
                        };
                    }
                    v
                }
                let assets = validate_assets(assets)?;
                for &id in assets {
                    match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
                        Asset::Spot(_) => {
                            std::hint::cold_path();
                            return Err(L1Err::Spot);
                        }
                        Asset::Perp(n) => {
                            groups.insert(n / 10000);
                        }
                    }
                }
            }
        }
    }
    Ok(Some(groups))
}
