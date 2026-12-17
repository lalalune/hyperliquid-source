#![forbid(unsafe_code)]
//! Info service: one boxed query per request kind.
use myinner::error::ActionError;
use myinner::types::*;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[inline(never)]
fn answer<Q, R, const N: usize>(state: &Lock<u64>, query: &Q, name: &str) -> R {
    black_box((state, query, name, N));
    if black_box(false) {
        panic!("answer");
    }
    black_box(None::<R>).unwrap()
}

macro_rules! queries {
    ($($method:ident($($arg:ident: $kind:ty),*) => $reply:ty, $id:literal, ($($use:ident),*);)*) => { $(
        #[inline(never)]
        fn $method<'a>(&'a self, $($arg: $kind,)* name: &'a str) -> BoxFuture<'a, $reply> {
            Box::pin(async move {
                let this = self;
                $(let $arg = $arg;)*
                let load: BoxFuture<'_, $reply> = Box::pin(async move { let query = ($($use),*); answer::<_, $reply, $id>(&this.state, &query, name) });
                load.await
            })
        }
    )* };
}
/// Wrappers that take the text itself: they check it and await the query built from it.
macro_rules! by_name {
    ($($method:ident($($arg:ident: $kind:ty),*) => $reply:ty, $id:literal;)*) => { $(
        #[inline(never)]
        fn $method<'a>(&'a self, text: String, name: &'a str $(, $arg: $kind)*) -> BoxFuture<'a, Result<$reply, ActionError>> {
            Box::pin(async move {
                if let Some(reply) = None::<Result<$reply, ActionError>> { return reply; }
                let this = self;
                let text = text;
                $(let $arg = $arg;)*
                let reply: Result<$reply, ActionError> = {
                    let text = check_name(text)?;
                let load: BoxFuture<'_, Result<$reply, ActionError>> = Box::pin(async move { let query = (text, $($arg),*); answer::<_, Result<$reply, ActionError>, $id>(&this.state, &query, name) });
                    load.await
                };
                reply
            })
        }
    )* };
}
/// The value of a query, or an early return of its error.
macro_rules! or_return {
    ($reply:expr) => {
        match $reply {
            Ok(value) => value,
            Err(error) => return Err(error.into()),
        }
    };
}
pub struct ByUser {
    pub user: Address,
}
pub struct ByDex {
    pub dex: String,
}
pub struct ByKey {
    pub user: UserKey,
}
pub struct Snapshot {
    pub request: FileQuery,
    pub out_path: String,
    pub include_height: bool,
}
pub struct Service {
    pub state: Arc<Lock<u64>>,
    pub caches: Arc<Caches>,
}
impl Service {
    queries! {
    file_snapshot(query: Snapshot) => (), 100, (query);
    num_vaults() => u64, 101, ();
    load_summaries() => Vec<Summary>, 102, ();
    load_auction(kind: Auction) => Opt2<5>, 103, (kind);
    load_role(user: Address) => Role, 104, (user);
    load_body(query: OutcomeQuery) => Option<(Option<(Body, Option<u64>)>, u64)>, 105, (query);
    load_detail(query: OutcomeQuery) => (Option<Detail>, Option<u64>), 106, (query);
    web_data2(query: ByKey) => Box<W<9>>, 1, (query);
    web_data3(query: ByUser) => Opt<8>, 2, (query);
    meta(query: ByDex) => Result<W<9>, ActionError>, 3, (query);
    all_perp_metas() => Vec<R<1>>, 4, ();
    spot_meta(debug: bool) => Listed<3>, 5, (debug);
    outcome_deployer_limits(query: ByDex) => Result<Vec<R<2>>, ActionError>, 7, (query);
    clearinghouse_state(query: DexUser) => Result<W<15>, ActionError>, 8, (query);
    spot_clearinghouse_state(query: FlagUser) => Opt<16>, 9, (query);
    open_orders(query: DexUser) => Result<Vec<R<3>>, ActionError>, 10, (query);
    exchange_status() => Status, 11, ();
    frontend_open_orders(query: DexUser) => Result<Vec<R<4>>, ActionError>, 12, (query);
    active_asset_data(query: DexUser) => Result<W<13>, ActionError>, 13, (query);
    user_vault_equities(query: ByUser) => Vec<R<6>>, 16, (query);
    leading_vaults(query: ByUser) => Vec<R<7>>, 17, (query);
    extra_agents(query: ByUser) => Vec<R<8>>, 18, (query);
    sub_accounts(query: DexUser) => Result<Vec<R<9>>, ActionError>, 19, (query);
    sub_accounts2(query: ByUser) => Result<Vec<R<10>>, ActionError>, 20, (query);
    user_fees(query: ByUser) => Opt<31>, 21, (query);
    user_rate_limit(query: ByUser) => W<4>, 22, (query);
    spot_deploy_state(query: ByUser) => Opt2<8>, 23, (query);
    votes(query: ByUser) => Vec<R<11>>, 26, (query);
    delegations(query: ByUser) => Vec<R<12>>, 27, (query);
    delegator_summary(query: ByUser) => W<4>, 28, (query);
    max_builder_fee(query: Builder) => u64, 29, (query);
    user_to_multi_sig_signers(query: ByUser) => Opt<0>, 30, (query);
    user_dex_abstraction(query: ByUser) => Option<bool>, 33, (query);
    validator_l1_votes() => Vec<R<14>>, 36, ();
    perp_dexs() => Vec<R<15>>, 38, ();
    bole_user_state(query: ByUser) => Opt<2>, 39, (query);
    bole_reserve_state(token: u64) => Result<W<13>, ActionError>, 40, (token);
    all_bole_reserve_states() => Status, 41, ();
    user_abstraction(query: ByUser) => Five, 42, (query);
    perp_annotation(query: ByDex) => Result<W<13>, ActionError>, 43, (query);
    perp_categories() => Status, 44, ();
    perp_concise_annotations() => Status, 45, ();
    token_annotation(token: u64) => Long<9>, 46, (token);
    token_concise_annotations() => Status, 47, ();
    settled_question(query: OutcomeQuery) => Option<Question>, 49, (query);
    approved_builders(query: ByUser) => Vec<R<16>>, 50, (query);
    gossip_priority_auction_status() => Long<3>, 51, ();
    outcome_templates() => Vec<R<17>>, 52, ();
    aqav2_interest_history(token: u64) => Triple, 53, (token);
    user_star_state(query: ByUser) => Status, 54, (query);
    }

    by_name! {
        perps_at_open_interest_cap() => Vec<R<13>>, 32;
        perp_dex_status() => W<1>, 34;
        perp_dex_limits() => W<7>, 35;
        margin_table(id: u32) => Result<W<7>, ActionError>, 37;
    }

    async fn auction(&self, name: &str, kind: Auction) -> Opt2<5> {
        self.load_auction(kind, name).await
    }

    async fn user_role(&self, user: Address, name: &str) -> Role {
        let now = now();
        let cached = self.caches.roles.read("user_role_cache_peek", |cache| cache.get(&user).copied());
        let kept = 'count: {
            if let Some(Cached { role, time, count }) = cached {
                if time > now && count > 60 {
                    return role;
                }
                if now.date == time.date {
                    break 'count count;
                }
            }
            0
        };
        let count = kept;
        let role = self.load_role(user, name).await;
        self.caches.roles.write("user_role_cache_update", |cache| {
            cache.insert(user, Cached { role, time: now, count: count.saturating_add(1) })
        });
        role
    }

    async fn combined(&self, id: u64, flag: bool, name: &str) -> Option<Combined> {
        let (body, stamp) = self.load_body(OutcomeQuery { id, flag }, name).await?;
        let (body, next) = body?;
        let detail = if let Some(id) = next {
            let reply = self.load_detail(OutcomeQuery { id, flag }, name).await;
            let _ = (stamp, id);
            match reply.0 {
                Some(detail) => Some(detail),
                missing => {
                    drop(missing);
                    None
                }
            }
        } else {
            None
        };
        Some(Combined::new(body, detail))
    }

    /// Serves one request. `name` is used from the capture; the other arguments move into the body.
    fn handle<'a>(
        &'a self,
        request: InfoRequest,
        chain: Chain,
        local: bool,
        name: &'static str,
        ip: IpAddr,
    ) -> BoxFuture<'a, Result<InfoResponse, Failure>> {
        Box::pin(async move {
            if let Some(reply) = None::<Result<InfoResponse, Failure>> {
                return reply;
            }
            let this = self;
            let request = request;
            let ip = ip;
            let chain = chain;
            let local = local;
            let _ = (chain, local);
            // Keeps the service in the future's state, as in the node. The original use is unknown.
            let _this = &this;
            let response = match request {
                InfoRequest::FileSnapshot { request, out_path, include_height } => {
                    if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST) {
                        let out_path = or_return!(check_name(out_path));
                        // The query is built after all three parts have moved.
                        this.file_snapshot(
                            (|request, out_path, include_height| Snapshot { request, out_path, include_height })(
                                request,
                                out_path,
                                include_height,
                            ),
                            name,
                        )
                        .await;
                    } else {
                        log(
                            &LogOptions::default(),
                            format_args!(
                                "{}",
                                Limited(format_args!(
                                    "not writing snapshot to file because request was not from localhost: {}",
                                    ip
                                ))
                            ),
                        );
                    }
                    InfoResponse::FileSnapshot
                }
                InfoRequest::WebData2 { user } => InfoResponse::WebData2(this.web_data2(ByKey { user }, name).await),
                InfoRequest::WebData3 { user } => InfoResponse::WebData3(this.web_data3(ByUser { user }, name).await),
                InfoRequest::Meta { dex } => InfoResponse::Meta(or_return!(this.meta(ByDex { dex }, name).await)),
                InfoRequest::AllPerpMetas => InfoResponse::AllPerpMetas(this.all_perp_metas(name).await),
                InfoRequest::SpotMeta { debug } => InfoResponse::SpotMeta(this.spot_meta(debug, name).await),
                InfoRequest::OutcomeMeta => {
                    InfoResponse::OutcomeMeta(this.caches.outcome_meta.read("outcome_meta_read", |meta| meta.clone()))
                }
                InfoRequest::OutcomeDeployerLimits { dex } => InfoResponse::OutcomeDeployerLimits(or_return!(
                    this.outcome_deployer_limits(ByDex { dex }, name).await
                )),
                InfoRequest::ClearinghouseState { user, dex } => InfoResponse::ClearinghouseState(or_return!(
                    this.clearinghouse_state(DexUser { dex, user }, name).await
                )),
                InfoRequest::SpotClearinghouseState { user, flag } => InfoResponse::SpotClearinghouseState(
                    this.spot_clearinghouse_state(FlagUser { flag, user }, name).await,
                ),
                InfoRequest::OpenOrders { user, dex } => {
                    InfoResponse::OpenOrders(or_return!(this.open_orders(DexUser { dex, user }, name).await))
                }
                InfoRequest::ExchangeStatus => InfoResponse::ExchangeStatus(this.exchange_status(name).await),
                InfoRequest::FrontendOpenOrders { user, dex } => InfoResponse::FrontendOpenOrders(or_return!(
                    this.frontend_open_orders(DexUser { dex, user }, name).await
                )),
                InfoRequest::ActiveAssetData { dex, user } => {
                    // Both errors meet in one result and are converted once.
                    let name_text = dex;
                    let dex;
                    let reply: Result<W<13>, ActionError> = 'reply: {
                        dex = match check_coin(name_text) {
                            Ok(dex) => dex,
                            Err(error) => break 'reply Err(error),
                        };
                        this.active_asset_data(DexUser { dex, user }, name).await
                    };
                    let reply = reply.map_err(Failure::from);
                    InfoResponse::ActiveAssetData(match reply {
                        Ok(value) => value,
                        Err(error) => return Err(error),
                    })
                }
                InfoRequest::MaxMarketOrderNtls => InfoResponse::MaxMarketOrderNtls(max_market_order_ntls()),
                InfoRequest::VaultSummaries { leader } => {
                    InfoResponse::VaultSummaries(small_vault_summaries(this, leader).await)
                }
                InfoRequest::UserVaultEquities { user } => {
                    InfoResponse::UserVaultEquities(this.user_vault_equities(ByUser { user }, name).await)
                }
                InfoRequest::LeadingVaults { user } => {
                    InfoResponse::LeadingVaults(this.leading_vaults(ByUser { user }, name).await)
                }
                InfoRequest::ExtraAgents { user } => {
                    InfoResponse::ExtraAgents(this.extra_agents(ByUser { user }, name).await)
                }
                InfoRequest::SubAccounts { user, dex } => {
                    InfoResponse::SubAccounts(or_return!(this.sub_accounts(DexUser { dex, user }, name).await))
                }
                InfoRequest::SubAccounts2 { user } => {
                    InfoResponse::SubAccounts2(or_return!(this.sub_accounts2(ByUser { user }, name).await))
                }
                InfoRequest::UserFees { user } => InfoResponse::UserFees(this.user_fees(ByUser { user }, name).await),
                InfoRequest::UserRateLimit { user } => {
                    let W([a, b, c, d]) = this.user_rate_limit(ByUser { user }, name).await;
                    InfoResponse::UserRateLimit { a, b, c, d }
                }
                InfoRequest::SpotDeployState { user } => {
                    InfoResponse::SpotDeployState(this.spot_deploy_state(ByUser { user }, name).await)
                }
                InfoRequest::SpotPairDeployAuctionStatus => {
                    InfoResponse::SpotPairDeployAuctionStatus(this.auction(name, Auction::SpotPair).await)
                }
                InfoRequest::PerpDeployAuctionStatus => {
                    InfoResponse::PerpDeployAuctionStatus(this.auction(name, Auction::Perp).await)
                }
                InfoRequest::Votes { user } => InfoResponse::Votes(this.votes(ByUser { user }, name).await),
                InfoRequest::Delegations { user } => {
                    InfoResponse::Delegations(this.delegations(ByUser { user }, name).await)
                }
                InfoRequest::DelegatorSummary { user } => {
                    InfoResponse::DelegatorSummary(this.delegator_summary(ByUser { user }, name).await)
                }
                InfoRequest::MaxBuilderFee { user, builder } => {
                    InfoResponse::MaxBuilderFee(this.max_builder_fee(Builder { user, builder }, name).await)
                }
                InfoRequest::UserToMultiSigSigners { user } => {
                    InfoResponse::UserToMultiSigSigners(this.user_to_multi_sig_signers(ByUser { user }, name).await)
                }
                InfoRequest::UserRole { user } => InfoResponse::UserRole(this.user_role(user, name).await),
                InfoRequest::PerpsAtOpenInterestCap { dex } => {
                    InfoResponse::PerpsAtOpenInterestCap(or_return!(this.perps_at_open_interest_cap(dex, name).await))
                }
                InfoRequest::UserDexAbstraction { user } => {
                    InfoResponse::UserDexAbstraction(this.user_dex_abstraction(ByUser { user }, name).await)
                }
                InfoRequest::PerpDexStatus { dex } => {
                    InfoResponse::PerpDexStatus(or_return!(this.perp_dex_status(dex, name).await))
                }
                InfoRequest::PerpDexLimits { dex } => {
                    InfoResponse::PerpDexLimits(or_return!(this.perp_dex_limits(dex, name).await))
                }
                InfoRequest::ValidatorL1Votes => InfoResponse::ValidatorL1Votes(this.validator_l1_votes(name).await),
                InfoRequest::MarginTable { dex, id } => {
                    InfoResponse::MarginTable(or_return!(or_return!(this.margin_table(dex, name, id).await)))
                }
                InfoRequest::PerpDexs => InfoResponse::PerpDexs(this.perp_dexs(name).await),
                InfoRequest::BoleUserState { user } => {
                    InfoResponse::BoleUserState(this.bole_user_state(ByUser { user }, name).await)
                }
                InfoRequest::BoleReserveState { token } => {
                    InfoResponse::BoleReserveState(or_return!(this.bole_reserve_state(token, name).await))
                }
                InfoRequest::AllBoleReserveStates => {
                    InfoResponse::AllBoleReserveStates(this.all_bole_reserve_states(name).await)
                }
                InfoRequest::UserAbstraction { user } => {
                    InfoResponse::UserAbstraction(this.user_abstraction(ByUser { user }, name).await)
                }
                InfoRequest::PerpAnnotation { dex } => {
                    InfoResponse::PerpAnnotation(or_return!(this.perp_annotation(ByDex { dex }, name).await))
                }
                InfoRequest::PerpCategories => InfoResponse::PerpCategories(this.perp_categories(name).await),
                InfoRequest::PerpConciseAnnotations => {
                    InfoResponse::PerpConciseAnnotations(this.perp_concise_annotations(name).await)
                }
                InfoRequest::TokenAnnotation { token } => {
                    InfoResponse::TokenAnnotation(this.token_annotation(token, name).await)
                }
                InfoRequest::TokenConciseAnnotations => {
                    InfoResponse::TokenConciseAnnotations(this.token_concise_annotations(name).await)
                }
                InfoRequest::SettledOutcome { id, flag } => {
                    InfoResponse::SettledOutcome(this.combined(id, flag, name).await)
                }
                InfoRequest::SettledQuestion { id, flag } => {
                    let reply = this.settled_question(OutcomeQuery { id, flag }, name).await;
                    InfoResponse::SettledQuestion(match reply.filter(|question| question.0.is_some()) {
                        Some(question) => question,
                        None => Question(None),
                    })
                }
                InfoRequest::ApprovedBuilders { user } => {
                    InfoResponse::ApprovedBuilders(this.approved_builders(ByUser { user }, name).await)
                }
                InfoRequest::GossipPriorityAuctionStatus => {
                    InfoResponse::GossipPriorityAuctionStatus(this.gossip_priority_auction_status(name).await)
                }
                InfoRequest::OutcomeTemplates => InfoResponse::OutcomeTemplates(this.outcome_templates(name).await),
                InfoRequest::Aqav2InterestHistory { token } => {
                    InfoResponse::Aqav2InterestHistory(this.aqav2_interest_history(token, name).await)
                }
                InfoRequest::UserStarState { user } => {
                    InfoResponse::UserStarState(this.user_star_state(ByUser { user }, name).await)
                }
            };
            Ok(response)
        })
    }
}

/// Cached vault summaries, read again when the number of vaults changes.
async fn compute_small_vault_summaries(this: &Service) -> Vec<Summary> {
    let _scope = black_box(0u64);
    this.load_summaries("compute_small_vault_summaries").await
}
async fn small_vault_summaries(this: &Service, leader: Option<Address>) -> Vec<Summary> {
    let num_vaults = this.num_vaults("num_vaults").await;
    if this.caches.small_vaults.read("small_vault_summaries_get_len", |cache| cache.len() as u64) != num_vaults {
        let fresh = compute_small_vault_summaries(this).await;
        this.caches.small_vaults.write("small_vault_summaries_update", |cache| *cache = fresh);
    }
    let cutoff = now().second as u64;
    this.caches.small_vaults.read("small_vault_summaries_get", |cache| {
        cache
            .iter()
            .filter(|row| match &leader {
                Some(leader) => row.leader == *leader,
                None => row.created >= cutoff,
            })
            .cloned()
            .collect()
    })
}

// A second user of every shared body keeps it a separate function, as it is in the node.
macro_rules! pollers {
    ($($poller:ident $word:literal;)*) => { $(
        #[inline(never)]
        fn $poller<'a>(this: &'a Service, user: Address, name: &'a str) -> BoxFuture<'a, u64> {
            Box::pin(async move {
                consume(this.user_role(user, name).await);
                consume(this.combined(1, true, name).await);
                consume(this.auction(name, Auction::Spot).await);
                consume(small_vault_summaries(this, Some(user)).await);
                $word
            })
        }
    )* };
}
pollers! { poll_a 0; poll_b 1; }

pub fn run_all() {
    let words = || black_box([0u64; 441]);
    let service = black_box(Service {
        state: Arc::new(Lock::new(0)),
        caches: Arc::new(Caches {
            head: words(),
            outcome_meta: Lock::new(Arc::new(W([0; 3]))),
            small_vaults: Lock::new(Vec::new()),
            roles: Lock::new(Default::default()),
        }),
    });
    drop(black_box(poll_a(&service, black_box([1; 20]), black_box("a"))));
    drop(black_box(poll_b(&service, black_box([1; 20]), black_box("b"))));
    let request = black_box(InfoRequest::SpotMeta { debug: black_box(true) });
    let future: BoxFuture<'_, Result<InfoResponse, Failure>> = (service.handle(
        request,
        black_box(Chain::Local),
        black_box(false),
        black_box("name"),
        black_box(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ));
    drop(black_box(future));
}
