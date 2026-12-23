//! Field types of the 0xb8-byte resting-order core cloned by node #115 0x2455120 (layout recovered from the target).
#[derive(Clone, Copy)] pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy)] pub struct Address(pub H160);
#[derive(Clone, Copy)] pub struct User(pub Address);
#[derive(Clone, Copy)] pub struct H128(pub [u8; 16]);
#[derive(Clone, Copy)] pub struct Cloid(pub H128);
#[derive(Clone, Copy)] pub struct Oid(pub u64);
#[derive(Clone, Copy)] pub struct TwapId(pub u64);
#[derive(Clone, Copy)] pub struct Decibps(pub u64);
#[derive(Clone, Copy)] pub struct PxPriv(pub std::num::NonZeroU64);
#[derive(Clone, Copy)] pub struct Px(pub PxPriv);
#[derive(Clone, Copy)] pub enum Side { Bid, Ask }
#[derive(Clone, Copy)] pub enum OrderDescription { Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, CloseForVaultWithdrawal, SpotDustConversion, BorrowLendLiquidation, TwapSlice(TwapId), TrailingStopMarket }
#[derive(Clone)] pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
#[derive(Clone, Copy)] pub struct BuilderShare { pub b: User, pub s: Decibps }
#[derive(Clone)] pub struct OrderBuilderInfo { pub f: Decibps, pub s: Vec<BuilderShare>, pub b: Address }
/// The 16-byte field at +0: a two-variant enum with a u64 tag whose payload is pointer-typed in at least one
/// variant (an integer payload in both variants makes LLVM copy it with one movups; #115 copies two GPR qwords).
#[cfg(not(feature = "int-head"))]
#[derive(Clone, Copy)] pub enum Head { A(u64), B(&'static u64) }
/// Control (feature int-head): integer payloads in both variants.
#[cfg(feature = "int-head")]
#[derive(Clone, Copy)] pub enum Head { A(u64), B(u64) }
#[derive(Clone)] pub struct OrderCore { pub timestamp: u64, pub head: Head, pub reduce_only: bool, pub relationships: Relationships, pub description: OrderDescription, pub cloid: Option<Cloid>, pub builder: Option<OrderBuilderInfo>, pub side: Side, pub limit_px: Px }
