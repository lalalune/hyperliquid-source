#![forbid(unsafe_code)]
#![allow(dead_code)]

use support::*;

pub mod t_mod {
    use support::Time12;
    pub static DEFAULT_TIME: Time12 = Time12([0x1a, 0x40, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    #[inline(never)]
    pub fn touch() -> &'static Time12 {
        &DEFAULT_TIME
    }
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn inner_register(ch: &mut Ch, arg: RegArg) -> Result<(usize, u64), L1Error> {
    if std::hint::black_box((ch as *mut _ as usize, &arg as *const _ as usize)).0 == 3 {
        return Err(L1Error::Small(1, 2));
    }
    if arg.tail_lo == 7 {
        panic!();
    }
    Ok((arg.coin.0.len(), arg.tail_lo as u64))
}

#[inline(never)]
fn insert_star_asset(map: &mut [u8; 0x30], asset: usize, val: u64) {
    if std::hint::black_box((map as *mut _ as usize, asset, val)).1 == 7 {
        panic!();
    }
}

#[inline(never)]
pub fn dexreg_register_asset(
    ch: &mut Ch,
    time: &Time12,
    arg: RegArg,
    star_val: Option<u64>,
) -> Result<(usize, u64), L1Error> {
    let (asset, px) = inner_register(ch, arg)?;
    if let MainOrHip3::Hip3(hip3) = &mut ch.meta {
        hip3.assets_at_oi_cap.insert(asset);
    }
    let t = *time;
    ch.oracles.push_checked(
        asset % 10000,
        OracleEntry {
            px1: px,
            px2: px,
            t1: t,
            px3: px,
            px4: px,
            t2: t,
            px5: px,
            px6: px,
            t3: t_mod::DEFAULT_TIME,
        },
    );
    if let Some(val) = star_val {
        if let MainOrHip3::Hip3(hip3) = &mut ch.meta {
            if let Some(star) = &mut hip3.ss {
                insert_star_asset(&mut star.asset_map, asset, val);
            }
        }
    }
    Ok((asset, px))
}

const MAX_PERPS: [usize; 4] = [15, 100, 100, 150];

#[inline(never)]
pub fn dexreg_validate_register_asset(
    ch: &Ch,
    arg: &RegArg,
    ctx: &ValidateCtx,
    main_ch: &Ch,
) -> Result<Option<u64>, L1Error> {
    let n_assets = ch.n_assets;
    let res = if let MainOrHip3::Hip3(hip3) = &ch.meta {
        if n_assets >= MAX_PERPS[ctx.chain as usize] {
            return Err(L1Error::Custom("Too many assets in perp dex".to_string()));
        }
        if ctx.margin_policy != MarginPolicy::AllowCross && !arg.only_isolated {
            return Err(L1Error::Custom("cross margin not supported".to_string()));
        }
        let star_res;
        let prefix = format!("{}:", hip3.schema.name);
        let coin = arg.coin.validate_ref()?;
        let Some(suffix) = coin.strip_prefix(&prefix) else {
            return Err(L1Error::UnknownPdi);
        };
        let max_len = 9usize;
        if suffix.is_empty() || suffix.len() > max_len {
            return Err(L1Error::Custom(format!(
                "asset name must be between 1 and {max_len} characters"
            )));
        }
        if suffix
            .chars()
            .any(|c| !(c.is_ascii_uppercase() || c.is_ascii_digit()))
        {
            return Err(L1Error::Custom(
                "asset name only accepts upper case characters and digits".to_string(),
            ));
        }
        if hip3.ss.is_some() {
            star_res = support::lookup_star_asset(suffix, main_ch);
            Some(star_res?)
        } else {
            None
        }
    } else {
        if n_assets > 9999 {
            return Err(L1Error::MaxAssets);
        }
        None
    };
    Ok(res)
}

#[inline(never)]
fn make_book(asset: usize, meta: u64) -> Book {
    if std::hint::black_box((asset, meta)).0 == 7 {
        panic!();
    }
    std::hint::black_box(None::<Book>).unwrap()
}

#[inline(never)]
pub fn dexreg_push_book(pd: &mut PerpDex, asset: usize, meta: u64) {
    pd.books.push(make_book(asset, meta));
}

#[inline(never)]
pub fn dexreg_clone_item(src: CloneSrc<'_>) -> CloneOut {
    let CloneSrc { s, map, tail } = src;
    CloneOut {
        name: s.to_string(),
        map: map.clone(),
        tail,
    }
}

#[inline(never)]
pub fn retire_book(b: Book) {
    std::hint::black_box(&b);
}

#[inline(never)]
pub fn clone_map_user(m: &L1Map<usize, u64>) -> L1Map<usize, u64> {
    m.clone()
}

fn main() {
    std::hint::black_box(t_mod::touch());
    std::hint::black_box(support::grow_oracles as fn(&mut Vec<OracleEntry>, OracleEntry));
    std::hint::black_box(support::grow_books as fn(&mut Vec<Book>, Book));
    std::hint::black_box(retire_book as fn(Book));
    std::hint::black_box(clone_map_user as fn(&L1Map<usize, u64>) -> L1Map<usize, u64>);
    std::hint::black_box(
        dexreg_register_asset as fn(&mut Ch, &Time12, RegArg, Option<u64>) -> Result<(usize, u64), L1Error>,
    );
    std::hint::black_box(
        dexreg_validate_register_asset
            as fn(&Ch, &RegArg, &ValidateCtx, &Ch) -> Result<Option<u64>, L1Error>,
    );
    std::hint::black_box(dexreg_push_book as fn(&mut PerpDex, usize, u64));
    std::hint::black_box(dexreg_clone_item as for<'a> fn(CloneSrc<'a>) -> CloneOut);
}
