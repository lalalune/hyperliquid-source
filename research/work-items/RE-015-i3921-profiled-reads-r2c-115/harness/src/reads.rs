//! One read per node address, instantiated by `r_<address>`. Several closures only call an accessor of the chain that lives in another
//! codegen unit; that split decides the bytes.
use crate::{lock::*, model::*, registry};
use sampler::{ActionError, Address};

#[inline(never)]
pub fn r_2a43d70(id: &Id, lock: &Lock<State>, first: Address, second: Address, site: &Site) -> u64 {
    lock.read_under(
        id,
        move |s| {
            vault(&s.chain.vaults, &first)
                .and_then(|v| v.followers.get(&second))
                .copied()
                .unwrap_or_default()
        },
        site,
    )
}

#[inline(never)]
pub fn r_2a44f40(id: &Id, lock: &Lock<State>, request: Request, site: &Site) -> Result<String, ActionError> {
    lock.read_whole(
        id,
        move |s| {
            let chain = &*s.chain;
            let request = request;
            registry::answer(chain, &request, request.user)
        },
        site,
    )
}

#[inline(never)]
pub fn r_2a4d0e0(id: &Id, lock: &Lock<State>, user: Address, site: &Site) -> Option<Allowance> {
    lock.read_whole(id, move |s| s.chain.allowance(user).cloned(), site)
}

#[inline(never)]
pub fn r_2a48e80(id: &Id, lock: &Lock<State>, site: &Site) -> Summaries {
    lock.read_whole(
        id,
        |s| {
            let chain = &*s.chain;
            let rows = chain.dexs.iter().map(|dex| {
                dex.present.as_ref()?;
                let context = chain.contexts.get(dex.context).ok_or(ActionError::Unknown).unwrap();
                sampler::summary(dex.id, dex, &context.inner)
            });
            Summaries { rows: rows.collect() }
        },
        site,
    )
}

#[inline(never)]
pub fn r_2a57250(id: &Id, lock: &Lock<State>, site: &Site) -> Option<PairReply> {
    lock.read_whole(
        id,
        |s| {
            let chain = &*s.chain;
            let time = chain.time;
            let pairs = chain.pairs.as_ref()?;
            let sides = registry::seconds(pairs).into_iter().map(SideName::from).collect();
            let auctions = pairs
                .rows
                .iter()
                .map(|r| sampler::auction_status(&r.auction, &chain.tokens, &{ time }))
                .collect();
            Some(PairReply { sides, auctions })
        },
        site,
    )
}

pub fn keep() {
    std::hint::black_box((
        (
            r_2a43d70 as *const (),
            r_2a44f40 as *const (),
            r_2a4d0e0 as *const (),
            r_2a48e80 as *const (),
            r_2a57250 as *const (),
        ),
        (
            hold::<std::collections::btree_set::IntoIter<Address>> as *const (),
            hold::<ActionError> as *const (),
            hold::<Summaries> as *const (),
            hold::<Result<String, ActionError>> as *const (),
            hold::<Option<PairReply>> as *const (),
        ),
        registry::row_count as *const (),
    ));
}
