//! RE-005 / #3912: independently authored clean-room Rust reconstruction of node #115
//! action-wire serializers (batch 6: L1ValidatorVoteBridgeDeposit arm and the eth-id struct serializer,
//! with the batch-4/5 types kept as controls) of the internally tagged rmp `Action::serialize`
//! (0x36b1600). RE-005-i3912-tagged-arm-l1status added the validatorL1Status arm and a Vec<u64> reserve
//! device in main; RE-005-i3912-tagged-arm-usd-class-transfer added SystemUsdClassTransferAction;
//! RE-005-i3912-tagged-arm-hip3-liquidator-transfer added Hip3LiquidatorTransferAction;
//! RE-005-i3912-tagged-arm-evm-raw-tx added EvmRawTxAction; RE-005-i3912-tagged-arm-sub-account-transfer added
//! SubAccountTransferAction; RE-005-i3912-tagged-arm-vault-transfer added VaultTransferAction;
//! RE-005-i3912-tagged-arm-evm-user-modify added EvmUserModifyAction; RE-005-i3912-tagged-arm-update-leverage
//! added UpdateLeverageAction; RE-005-i3912-tagged-arm-sub-account-spot-transfer added SubAccountSpotTransferAction;
//! RE-005-i3912-tagged-arm-send-asset added SendAssetAction; RE-005-i3912-tagged-arm-net-child-vault-positions
//! adds NetChildVaultPositionsAction with stand-in element types (see README). Each arm struct is serialized through
//! `serde::__private::ser::TaggedSerializer<&mut rmp_serde::Serializer<..>>`.
#![forbid(unsafe_code)]

use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Expands to a long straight-line mixing sequence (stand-in bulk for module-sized codegen units).
#[macro_export]
macro_rules! pad_body {
    ($a:ident, $b:ident; $($k:literal)*) => {
        $(
            $a = $a.rotate_left($k % 63 + 1) ^ $b.wrapping_mul(2 * $k + 3);
            $b = $b.wrapping_add($a >> ($k % 61 + 1));
        )*
    };
}

// Stand-in arm payloads for the Filler* variants; no wire-schema claim.
#[derive(Serialize, Default)]
pub struct Filler0 { pub f0: u64, pub f1: String }

#[derive(Serialize, Default)]
pub struct Filler1 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler2 { pub f0: i64, pub f1: u8, pub f2: Vec<String>, pub f3: u16 }

#[derive(Serialize, Default)]
pub struct Filler3 { pub f0: u16, pub f1: u64, pub f2: String, pub f3: u32, pub f4: bool }

#[derive(Serialize, Default)]
pub struct Filler4 { pub f0: u32, pub f1: bool }

#[derive(Serialize, Default)]
pub struct Filler5 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8 }

#[derive(Serialize, Default)]
pub struct Filler6 { pub f0: Vec<String>, pub f1: u16, pub f2: u64, pub f3: String }

#[derive(Serialize, Default)]
pub struct Filler7 { pub f0: String, pub f1: u32, pub f2: bool, pub f3: Option<u64>, pub f4: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler8 { pub f0: Option<u64>, pub f1: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler9 { pub f0: u8, pub f1: Vec<String>, pub f2: u16 }

#[derive(Serialize, Default)]
pub struct Filler10 { pub f0: u64, pub f1: String, pub f2: u32, pub f3: bool }

#[derive(Serialize, Default)]
pub struct Filler11 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64>, pub f3: i64, pub f4: u8 }

#[derive(Serialize, Default)]
pub struct Filler12 { pub f0: i64, pub f1: u8 }

#[derive(Serialize, Default)]
pub struct Filler13 { pub f0: u16, pub f1: u64, pub f2: String }

#[derive(Serialize, Default)]
pub struct Filler14 { pub f0: u32, pub f1: bool, pub f2: Option<u64>, pub f3: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler15 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8, pub f3: Vec<String>, pub f4: u16 }

#[derive(Serialize, Default)]
pub struct Filler16 { pub f0: Vec<String>, pub f1: u16 }

#[derive(Serialize, Default)]
pub struct Filler17 { pub f0: String, pub f1: u32, pub f2: bool }

#[derive(Serialize, Default)]
pub struct Filler18 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: i64, pub f3: u8 }

#[derive(Serialize, Default)]
pub struct Filler19 { pub f0: u8, pub f1: Vec<String>, pub f2: u16, pub f3: u64, pub f4: String }

#[derive(Serialize, Default)]
pub struct Filler20 { pub f0: u64, pub f1: String }

#[derive(Serialize, Default)]
pub struct Filler21 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler22 { pub f0: i64, pub f1: u8, pub f2: Vec<String>, pub f3: u16 }

#[derive(Serialize, Default)]
pub struct Filler23 { pub f0: u16, pub f1: u64, pub f2: String, pub f3: u32, pub f4: bool }

#[derive(Serialize, Default)]
pub struct Filler24 { pub f0: u32, pub f1: bool }

#[derive(Serialize, Default)]
pub struct Filler25 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8 }

#[derive(Serialize, Default)]
pub struct Filler26 { pub f0: Vec<String>, pub f1: u16, pub f2: u64, pub f3: String }

#[derive(Serialize, Default)]
pub struct Filler27 { pub f0: String, pub f1: u32, pub f2: bool, pub f3: Option<u64>, pub f4: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler28 { pub f0: Option<u64>, pub f1: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler29 { pub f0: u8, pub f1: Vec<String>, pub f2: u16 }

#[derive(Serialize, Default)]
pub struct Filler30 { pub f0: u64, pub f1: String, pub f2: u32, pub f3: bool }

#[derive(Serialize, Default)]
pub struct Filler31 { pub f0: bool, pub f1: Option<u64>, pub f2: Vec<u64>, pub f3: i64, pub f4: u8 }

#[derive(Serialize, Default)]
pub struct Filler32 { pub f0: i64, pub f1: u8 }

#[derive(Serialize, Default)]
pub struct Filler33 { pub f0: u16, pub f1: u64, pub f2: String }

#[derive(Serialize, Default)]
pub struct Filler34 { pub f0: u32, pub f1: bool, pub f2: Option<u64>, pub f3: Vec<u64> }

#[derive(Serialize, Default)]
pub struct Filler35 { pub f0: Vec<u64>, pub f1: i64, pub f2: u8, pub f3: Vec<String>, pub f4: u16 }

#[derive(Serialize, Default)]
pub struct Filler36 { pub f0: Vec<String>, pub f1: u16 }

#[derive(Serialize, Default)]
pub struct Filler37 { pub f0: String, pub f1: u32, pub f2: bool }

#[derive(Serialize, Default)]
pub struct Filler38 { pub f0: Option<u64>, pub f1: Vec<u64>, pub f2: i64, pub f3: u8 }

#[derive(Serialize, Default)]
pub struct Filler39 { pub f0: u8, pub f1: Vec<String>, pub f2: u16, pub f3: u64, pub f4: String }

/// Stand-in users of the rmp length writers outside the Action module.
pub mod lens {
    pub fn put_lens(v: &mut Vec<u8>, n: u32) {
        let mut w = &mut *v;
        rmp::encode::write_map_len(&mut w, n).unwrap();
        rmp::encode::write_array_len(&mut w, n).unwrap();
    }
    use serde::Serialize;
    /// Account abstraction mode (unit variants serialized as one-letter strings; variant names are stand-ins).
    #[derive(Serialize, Clone, Copy, Debug, Default)]
    pub enum Abstraction {
        #[default]
        #[serde(rename = "e")]
        E,
        #[serde(rename = "i")]
        I,
        #[serde(rename = "z")]
        Z,
        #[serde(rename = "u")]
        U,
        #[serde(rename = "p")]
        P,
    }
    /// Stand-in direct user of the eth-id serializer outside the bridge module (node #115 has 4 callers of 0x44d3300).
    pub fn encode_eth_id(e: &super::bridge::EthId) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(e)
    }

    /// Stand-in bulk (keeps this module its own codegen unit, as the node's much larger modules are).
    #[inline(never)]
    pub fn pad_lens(mut a: u64, mut b: u64) -> u64 {
        crate::pad_body!(a, b; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399);
        a ^ b
    }

}

/// Bridge-deposit vote payload types (own module; layout from node #115 field offsets).
pub mod bridge {
    use serde::Serialize;

    #[derive(Serialize, Clone, Copy, Debug, Default)]
    pub enum EthEventKind {
        #[default]
        Deposit,
        InvalidatedWithdrawal,
        RequestedWithdrawal,
        FinalizedWithdrawal,
        FinalizedValidatorSetUpdate,
        RequestedValidatorSetUpdateEvent,
    }

    #[derive(Serialize, Clone, Debug, Default)]
    pub struct EthId {
        pub b: u64,
        pub t: u64,
        pub e: EthEventKind,
        pub i: u64,
        pub h: ethers_core::types::H256,
    }

    #[derive(Serialize, Clone, Debug, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct BridgeDeposit {
        pub user: ethers_core::types::H160,
        pub usd: Units,
        pub eth_id: EthId,
    }
    #[derive(Serialize, Clone, Copy, Debug, Default)]
    pub struct Units(pub u64);
    /// Stand-in bulk (keeps this module its own codegen unit, as the node's much larger modules are).
    #[inline(never)]
    pub fn pad_bridge(mut a: u64, mut b: u64) -> u64 {
        crate::pad_body!(a, b; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399);
        a ^ b
    }

}

/// Arm payload structs (own module: node #115 places these serializers away from 0x36b1600).
pub mod arms {
    use super::*;

    #[derive(Serialize, Default)]
    pub struct ScheduleCancelAction {
        #[serde(skip_serializing_if = "Option::is_none")]
        pub time: Option<u64>,
    }

    #[derive(Serialize, Default)]
    pub struct ReassessFeesAction {}

    #[derive(Serialize, Default)]
    pub struct CDeposit2Action {
        pub wei: u64,
    }

    #[derive(Serialize, Default)]
    pub struct SetReferrerAction {
        pub code: String,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct SetDisplayNameAction {
        pub display_name: String,
    }

    #[derive(Serialize, Default)]
    pub struct RegisterReferrerAction {
        pub code: String,
    }

    #[derive(Serialize, Default)]
    pub struct CreateSubAccountAction {
        pub name: String,
    }



    #[derive(Serialize, Default)]
    pub struct AgentSetAbstractionAction {
        pub abstraction: super::lens::Abstraction,
    }

    #[derive(Serialize, Default)]
    pub struct L1ValidatorVoteBridgeDepositAction {
        pub action: super::bridge::BridgeDeposit,
    }

    #[derive(Serialize, Default)]
    pub struct ReserveRequestWeightAction {
        pub weight: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub destination: Option<ethers_core::types::H160>,
    }

    #[derive(Serialize, Default)]
    pub struct ValidatorL1StatusAction {
        pub v: Option<ethers_core::types::H160>,
    }

    #[derive(Serialize, Default, Clone, Copy)]
    pub struct Ntl(pub u64);

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct SystemUsdClassTransferAction {
        pub ntl: Ntl,
        pub to_perp: bool,
    }

    #[derive(Serialize, Default, Clone)]
    pub struct Dex(pub String);

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct Hip3LiquidatorTransferAction {
        pub dex: Dex,
        pub ntl: Ntl,
        pub is_deposit: bool,
    }

    #[derive(Serialize, Default)]
    pub struct Unvalidated<T>(pub T);

    #[derive(Serialize, Default)]
    pub struct EvmRawTxAction {
        pub data: Unvalidated<Vec<u8>>,
    }

    #[derive(Serialize, Default, Clone, Copy)]
    pub struct Usd(pub u64);

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct SubAccountTransferAction {
        pub sub_account_user: ethers_core::types::H160,
        pub is_deposit: bool,
        pub usd: Usd,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct VaultTransferAction {
        pub vault_address: ethers_core::types::H160,
        pub is_deposit: bool,
        pub usd: Usd,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct EvmUserModifyAction {
        pub using_big_blocks: Option<bool>,
    }

    #[derive(Serialize, Clone, Copy)]
    pub struct Leverage(pub std::num::NonZeroU32);

    #[derive(Serialize, Default, Clone, Copy)]
    pub struct AssetIdx(pub u32);

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UpdateLeverageAction {
        pub asset: AssetIdx,
        pub is_cross: bool,
        pub leverage: Leverage,
    }

    #[derive(Serialize, Default, Clone)]
    pub struct TokenName(pub String);

    #[derive(Serialize, Default, Clone)]
    pub struct AmountStr(pub String);

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct SubAccountSpotTransferAction {
        pub sub_account_user: ethers_core::types::H160,
        pub is_deposit: bool,
        pub token: TokenName,
        pub amount: AmountStr,
    }

    #[derive(Serialize, Default, Clone)]
    pub struct Txt(pub String);

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct SendAssetAction {
        pub destination: Txt,
        pub source_dex: Txt,
        pub destination_dex: Txt,
        pub token: Txt,
        pub amount: Txt,
        pub from_sub_account: String,
        pub nonce: u64,
    }

    #[derive(Serialize, Default)]
    pub struct UnvalidatedCollection<T>(pub T);

    #[derive(Serialize, Default)]
    pub struct AssetPos {
        pub a: u32,
        pub p: u64,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct NetChildVaultPositionsAction {
        pub child_vault_addresses: Vec<ethers_core::types::H160>,
        pub assets: UnvalidatedCollection<Vec<AssetPos>>,
    }

    #[derive(Serialize, Default)]
    pub struct OrderStandIn {
        pub a: u32,
        pub b: bool,
        pub p: String,
        pub s: String,
        pub r: bool,
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub enum Grouping {
        #[default]
        Na,
        NormalTpsl,
        PositionTpsl,
        #[serde(rename = "p")]
        P(u32),
    }

    /// Stand-in bulk (keeps this module its own codegen unit, as the node's much larger modules are).
    #[inline(never)]
    pub fn pad_arms(mut a: u64, mut b: u64) -> u64 {
        crate::pad_body!(a, b; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399);
        a ^ b
    }

}

/// Internally tagged action enum (own module).
pub mod action {
    use super::arms::*;
    use super::*;

    // ValidatorL1Stream and Order arm payloads live with `Action` (node #115 places their serializers 0x36ab7f0/0x36adf90 next to
    // 0x36b1600, i.e. in the same codegen unit). Order/builder element types are stand-ins.
    #[derive(Serialize, Default)]
    pub struct BuilderStandIn {
        pub b: String,
        pub f: u64,
        pub x: [u64; 3],
    }

    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct ValidatorL1StreamAction {
        pub risk_free_rate: String,
    }

    #[derive(Serialize, Default)]
    pub struct OrderAction {
        pub orders: Vec<OrderStandIn>,
        pub grouping: Grouping,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub builder: Option<BuilderStandIn>,
    }

    // Filler* stand-in variants (defined in `arms`): node #115 Action has 92 variants
    // (0x36b1600 is 10,621 B). They keep both modules their own codegen units. No wire-schema claim.
    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "camelCase")]
    pub enum Action {
        ScheduleCancel(ScheduleCancelAction),
        ReassessFees(ReassessFeesAction),
        CDeposit2(CDeposit2Action),
        SetReferrer(SetReferrerAction),
        SetDisplayName(SetDisplayNameAction),
        RegisterReferrer(RegisterReferrerAction),
        CreateSubAccount(CreateSubAccountAction),
        ValidatorL1Stream(ValidatorL1StreamAction),
        ReserveRequestWeight(ReserveRequestWeightAction),
        AgentSetAbstraction(AgentSetAbstractionAction),
        L1ValidatorVoteBridgeDeposit(L1ValidatorVoteBridgeDepositAction),
        #[serde(rename = "VoteEthDepositAction")]
        VoteEthDeposit(super::bridge::BridgeDeposit),
        Order(OrderAction),
        ValidatorL1Status(ValidatorL1StatusAction),
        #[serde(rename = "SystemUsdClassTransferAction")]
        SystemUsdClassTransfer(SystemUsdClassTransferAction),
        Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction),
        EvmRawTx(EvmRawTxAction),
        SubAccountTransfer(SubAccountTransferAction),
        VaultTransfer(VaultTransferAction),
        EvmUserModify(EvmUserModifyAction),
        #[serde(rename = "updateLeverage")]
        UpdateUserLeverage(UpdateLeverageAction),
        SubAccountSpotTransfer(SubAccountSpotTransferAction),
        SendAsset(SendAssetAction),
        #[serde(rename = "NetChildVaultPositionsAction")]
        NetChildVaultPositions(NetChildVaultPositionsAction),
        Filler0(Filler0),
        Filler1(Filler1),
        Filler2(Filler2),
        Filler3(Filler3),
        Filler4(Filler4),
        Filler5(Filler5),
        Filler6(Filler6),
        Filler7(Filler7),
        Filler8(Filler8),
        Filler9(Filler9),
        Filler10(Filler10),
        Filler11(Filler11),
        Filler12(Filler12),
        Filler13(Filler13),
        Filler14(Filler14),
        Filler15(Filler15),
        Filler16(Filler16),
        Filler17(Filler17),
        Filler18(Filler18),
        Filler19(Filler19),
        Filler20(Filler20),
        Filler21(Filler21),
        Filler22(Filler22),
        Filler23(Filler23),
        Filler24(Filler24),
        Filler25(Filler25),
        Filler26(Filler26),
        Filler27(Filler27),
        Filler28(Filler28),
        Filler29(Filler29),
        Filler30(Filler30),
        Filler31(Filler31),
        Filler32(Filler32),
        Filler33(Filler33),
        Filler34(Filler34),
        Filler35(Filler35),
        Filler36(Filler36),
        Filler37(Filler37),
        Filler38(Filler38),
        Filler39(Filler39),
    }
    /// Stand-in bulk (keeps this module its own codegen unit, as the node's much larger modules are).
    #[inline(never)]
    pub fn pad_action(mut a: u64, mut b: u64) -> u64 {
        crate::pad_body!(a, b; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 337 338 339 340 341 342 343 344 345 346 347 348 349 350 351 352 353 354 355 356 357 358 359 360 361 362 363 364 365 366 367 368 369 370 371 372 373 374 375 376 377 378 379 380 381 382 383 384 385 386 387 388 389 390 391 392 393 394 395 396 397 398 399);
        a ^ b
    }

}

use action::*;
use arms::*;

#[inline(never)]
pub fn encode_named(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}

#[inline(never)]
pub fn encode_unnamed(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(a)
}

pub fn encode_grouping(g: &Grouping) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(g)
}
fn check(a: &Action, named_want: &[u8], unnamed_want: &[u8]) {
    assert_eq!(encode_named(black_box(a)).unwrap(), named_want);
    assert_eq!(encode_unnamed(black_box(a)).unwrap(), unnamed_want);
}

fn main() {
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(7));
    black_box(&words);
    check(&Action::ScheduleCancel(ScheduleCancelAction { time: Some(5) }),
          b"\x82\xa4type\xaescheduleCancel\xa4time\x05", b"\x92\xaescheduleCancel\x05");
    check(&Action::ScheduleCancel(ScheduleCancelAction { time: None }),
          b"\x81\xa4type\xaescheduleCancel", b"\x91\xaescheduleCancel");
    check(&Action::ReassessFees(ReassessFeesAction {}),
          b"\x81\xa4type\xacreassessFees", b"\x91\xacreassessFees");
    check(&Action::SystemUsdClassTransfer(SystemUsdClassTransferAction { ntl: Ntl(5), to_perp: true }),
          b"\x83\xa4type\xbcSystemUsdClassTransferAction\xa3ntl\x05\xa6toPerp\xc3", b"\x93\xbcSystemUsdClassTransferAction\x05\xc3");
    check(&Action::Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction { dex: Dex(String::from("x")), ntl: Ntl(5), is_deposit: false }),
          b"\x84\xa4type\xb6hip3LiquidatorTransfer\xa3dex\xa1x\xa3ntl\x05\xa9isDeposit\xc2", b"\x94\xb6hip3LiquidatorTransfer\xa1x\x05\xc2");
    check(&Action::EvmRawTx(EvmRawTxAction { data: Unvalidated(vec![1]) }),
          b"\x82\xa4type\xa8evmRawTx\xa4data\x91\x01", b"\x92\xa8evmRawTx\x91\x01");
    check(&Action::SubAccountTransfer(SubAccountTransferAction { usd: Usd(5), is_deposit: true, ..Default::default() }),
          &[b"\x84\xa4type\xb2subAccountTransfer\xaesubAccountUser\xd9\x2a0x".as_slice(), &[b'0'; 40], b"\xa9isDeposit\xc3\xa3usd\x05"].concat(),
          &[b"\x94\xb2subAccountTransfer\xd9\x2a0x".as_slice(), &[b'0'; 40], b"\xc3\x05"].concat());
    check(&Action::VaultTransfer(VaultTransferAction { usd: Usd(5), is_deposit: true, ..Default::default() }),
          &[b"\x84\xa4type\xadvaultTransfer\xacvaultAddress\xd9\x2a0x".as_slice(), &[b'0'; 40], b"\xa9isDeposit\xc3\xa3usd\x05"].concat(),
          &[b"\x94\xadvaultTransfer\xd9\x2a0x".as_slice(), &[b'0'; 40], b"\xc3\x05"].concat());
    check(&Action::EvmUserModify(EvmUserModifyAction { using_big_blocks: Some(true) }),
          b"\x82\xa4type\xadevmUserModify\xaeusingBigBlocks\xc3", b"\x92\xadevmUserModify\xc3");
    check(&Action::UpdateUserLeverage(UpdateLeverageAction { asset: AssetIdx(3), is_cross: true, leverage: Leverage(std::num::NonZeroU32::new(5).unwrap()) }),
          b"\x84\xa4type\xaeupdateLeverage\xa5asset\x03\xa7isCross\xc3\xa8leverage\x05", b"\x94\xaeupdateLeverage\x03\xc3\x05");
    check(&Action::SubAccountSpotTransfer(SubAccountSpotTransferAction { is_deposit: true, token: TokenName(String::from("t")), amount: AmountStr(String::from("1")), ..Default::default() }),
          &[b"\x85\xa4type\xb6subAccountSpotTransfer\xaesubAccountUser\xd9\x2a0x".as_slice(), &[b'0'; 40], b"\xa9isDeposit\xc3\xa5token\xa1t\xa6amount\xa11"].concat(),
          &[b"\x95\xb6subAccountSpotTransfer\xd9\x2a0x".as_slice(), &[b'0'; 40], b"\xc3\xa1t\xa11"].concat());
    check(&Action::SendAsset(SendAssetAction { nonce: 7, ..Default::default() }),
          b"\x88\xa4type\xa9sendAsset\xabdestination\xa0\xa9sourceDex\xa0\xaedestinationDex\xa0\xa5token\xa0\xa6amount\xa0\xaefromSubAccount\xa0\xa5nonce\x07", b"\x98\xa9sendAsset\xa0\xa0\xa0\xa0\xa0\xa0\x07");
    check(&Action::NetChildVaultPositions(NetChildVaultPositionsAction::default()),
          b"\x83\xa4type\xbcNetChildVaultPositionsAction\xb3childVaultAddresses\x90\xa6assets\x90", b"\x93\xbcNetChildVaultPositionsAction\x90\x90");
    check(&Action::ValidatorL1Status(ValidatorL1StatusAction { v: None }),
          b"\x82\xa4type\xb1validatorL1Status\xa1v\xc0", b"\x92\xb1validatorL1Status\xc0");
    check(&Action::CDeposit2(CDeposit2Action { wei: 300 }),
          b"\x82\xa4type\xa9cDeposit2\xa3wei\xcd\x01\x2c", b"\x92\xa9cDeposit2\xcd\x01\x2c");
    check(&Action::SetReferrer(SetReferrerAction { code: "AB".into() }),
          b"\x82\xa4type\xabsetReferrer\xa4code\xa2AB", b"\x92\xabsetReferrer\xa2AB");
    check(&Action::SetDisplayName(SetDisplayNameAction { display_name: "n".into() }),
          b"\x82\xa4type\xaesetDisplayName\xabdisplayName\xa1n", b"\x92\xaesetDisplayName\xa1n");
    check(&Action::RegisterReferrer(RegisterReferrerAction { code: "C".into() }),
          b"\x82\xa4type\xb0registerReferrer\xa4code\xa1C", b"\x92\xb0registerReferrer\xa1C");
    check(&Action::CreateSubAccount(CreateSubAccountAction { name: "s".into() }),
          b"\x82\xa4type\xb0createSubAccount\xa4name\xa1s", b"\x92\xb0createSubAccount\xa1s");
    check(&Action::ValidatorL1Stream(ValidatorL1StreamAction { risk_free_rate: "0.05".into() }),
          b"\x82\xa4type\xb1validatorL1Stream\xacriskFreeRate\xa40.05", b"\x92\xb1validatorL1Stream\xa40.05");
    check(&Action::ReserveRequestWeight(ReserveRequestWeightAction { weight: 7, destination: None }),
          b"\x82\xa4type\xb4reserveRequestWeight\xa6weight\x07", b"\x92\xb4reserveRequestWeight\x07");
    let d = Action::ReserveRequestWeight(ReserveRequestWeightAction { weight: 7, destination: Some(Default::default()) });
    assert!(encode_named(black_box(&d)).unwrap().ends_with(b"\xd9\x2a0x0000000000000000000000000000000000000000"));
    check(&Action::Order(OrderAction { orders: vec![], grouping: Grouping::Na, builder: None }),
          b"\x83\xa4type\xa5order\xa6orders\x90\xa8grouping\xa2na", b"\x93\xa5order\x90\xa2na");
    assert_eq!(encode_grouping(black_box(&Grouping::P(3))).unwrap(), b"\x81\xa1p\x03");
    let mut lv = Vec::new();
    lens::put_lens(black_box(&mut lv), 2);
    assert_eq!(lv, b"\x82\x92");
    for k in 0..3u16 {
        let f = Action::Filler3(Filler3 { f0: k, ..Default::default() });
        assert!(!encode_named(black_box(&f)).unwrap().is_empty());
    }
    for (a, c) in [(lens::Abstraction::E, b'e'), (lens::Abstraction::I, b'i'), (lens::Abstraction::Z, b'z'),
                   (lens::Abstraction::U, b'u'), (lens::Abstraction::P, b'p')] {
        let x = Action::AgentSetAbstraction(AgentSetAbstractionAction { abstraction: a });
        let n = encode_named(black_box(&x)).unwrap();
        assert_eq!(&n[..], &[b"\x82\xa4type\xb3agentSetAbstraction\xababstraction\xa1".as_slice(), &[c]].concat()[..]);
        let u = encode_unnamed(black_box(&x)).unwrap();
        assert_eq!(&u[..], &[b"\x92\xb3agentSetAbstraction\xa1".as_slice(), &[c]].concat()[..]);
    }
    let bd = Action::L1ValidatorVoteBridgeDeposit(L1ValidatorVoteBridgeDepositAction {
        action: bridge::BridgeDeposit { usd: bridge::Units(5), ..Default::default() },
    });
    let n = encode_named(black_box(&bd)).unwrap();
    assert!(n.starts_with(b"\x82\xa4type\xbcl1ValidatorVoteBridgeDeposit\xa6action\x83\xa4user\xd9*0x"));
    let u = encode_unnamed(black_box(&bd)).unwrap();
    assert!(u.starts_with(b"\x92\xbcl1ValidatorVoteBridgeDeposit\x93\xd9*0x"));
    assert!(u.ends_with(&[b"\x05\x95\x00\x00\xa7Deposit\x00\xd9B0x".as_slice(), &[b'0'; 64]].concat()));
    let ved = Action::VoteEthDeposit(bridge::BridgeDeposit { usd: bridge::Units(7), ..Default::default() });
    assert!(encode_named(black_box(&ved)).unwrap().starts_with(b"\x84\xa4type\xb4VoteEthDepositAction\xa4user"));
    assert_eq!(lens::encode_eth_id(black_box(&bridge::EthId::default())).unwrap()[..3], [0x85, 0xa1, b'b']);
    let eid = bridge::EthId { b: 1, t: 2, e: bridge::EthEventKind::FinalizedWithdrawal, i: 3, h: Default::default() };
    let mut want = b"\x85\xa1b\x01\xa1t\x02\xa1e\xb3FinalizedWithdrawal\xa1i\x03\xa1h\xd9\x420x".to_vec();
    want.extend_from_slice(&[b'0'; 64]);
    assert_eq!(lens::encode_eth_id(black_box(&eid)).unwrap(), want);
    let q = lens::pad_lens(1, 2) ^ bridge::pad_bridge(3, 4) ^ arms::pad_arms(5, 6) ^ action::pad_action(7, 8);
    assert_ne!(black_box(q), 0x1234_5678_9abc_def0);
    println!("ok");
}
