//! Replies written after the #115 central router returns.
//!
//! Every caller converts a returned error with one of three 586-byte copies
//! of the same function, `0x25f77a0`, `0x46de430` and `0x4e4c690`. Each copy
//! jumps on the error's `u16` tag through its own 418-entry table to one of
//! three arms, and all three tables select the same arm for every tag:
//!
//! * `+0x27` renders the error with `ToString` through the Display body
//!   `0x46ef710`.
//! * `+0x9a` renders the same text. When the caller's flag byte is nonzero it
//!   then forces `LazyLock<StaticConfig>` (`0x64f06c0`, initializer
//!   `0x17785f0`) and reads nothing from it.
//! * `+0x120` never calls Display. It formats the public code returned by
//!   `0x46f3210` (table `0x7de728`) as `Unexpected error (code={})` and then
//!   forces the same `LazyLock` whatever the flag.
//!
//! The success converter `0x36aec00` keeps the reply tag of the router
//! result. Tag 14 writes only the tag. Tag 15 never reaches it: the callers
//! store the converted error `String` under tag 15 instead.
//! Evidence: `research/work-items/RE-010-node115-action-error-replies`.
//!
//! Tags 0 (order) and 1 (cancel) map item vectors. Each 0x70-byte item
//! result is either the word 0x1a2 at +0 or a native error, which goes
//! through copy `0x46de430` with the converter's flag byte. The serde_json
//! writers `0x59227c0` (`FSignedActionResult`) and `0x4d8e0a0`
//! (`FActionSuccess`) give the JSON form of a reply. Filled and resting
//! items carry binary64 quantities, which the JSON writer turns into text
//! through `0x44a61d0` (see [`quantity_text`]).
//! Evidence: `research/work-items/RE-010-node115-order-cancel-replies`.

use crate::selection::HandlerResult;
use action_wire::{
    error_display::{arguments, known_wire_error_text, ERROR_TAG_COUNT},
    Address,
};
use serde::Serialize;

/// The reply tag that carries a converted error (`mov byte [..], 0xf`).
pub const ERROR_REPLY_TAG: u8 = 15;
/// The success tag whose arm `0x36aef1f` writes no payload.
pub const DEFAULT_REPLY_TAG: u8 = 14;
/// Literal pieces of template `0x449bd4`, around one `u32` argument.
pub const MASKED_PREFIX: &str = "Unexpected error (code=";
pub const MASKED_SUFFIX: &str = ")";
/// `FActionSuccess` variant names by success reply tag, from serde's
/// `AdjacentlyTaggedEnumVariant` records at `0x649c4f8 + 0x28 * tag`.
pub const SUCCESS_TYPE_NAMES: [&str; 15] = [
    "order",
    "cancel",
    "createVault",
    "liquidation",
    "twapOrder",
    "twapCancel",
    "trailingStop",
    "createSubAccount",
    "token",
    "spot",
    "validatorVote",
    "governanceProposal",
    "setGlobal",
    "delayed",
    "default",
];
/// Order item names by item tag, from table `0x91d23c` of `0x51899c0`.
pub const ORDER_STATUS_NAMES: [&str; 5] = [
    "filled",
    "resting",
    "waitingForFill",
    "waitingForTrigger",
    "error",
];

/// The arm selected for one error tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorReplyClass {
    /// `+0x27`: the Display text.
    Display,
    /// `+0x9a`: the Display text, then a flag-gated `StaticConfig` force.
    DisplayFlagged,
    /// `+0x120`: the public code in place of the text, then a `StaticConfig` force.
    Masked,
}

use ErrorReplyClass::{Display as D, DisplayFlagged as F, Masked as M};

/// Arm per tag, 20 tags per row, from the identical tables at `0x5f0510`,
/// `0x7d7b94` and `0x9179b8`.
#[rustfmt::skip]
const CLASSES: [ErrorReplyClass; ERROR_TAG_COUNT] = [
    D, D, D, D, D, D, D, D, D, D, D, D, D, D, D, D, D, D, D, D,
    D, D, D, D, D, F, D, F, D, F, F, D, D, M, M, M, M, M, M, F,
    F, D, D, M, F, D, F, F, D, D, D, F, D, F, F, M, F, M, F, D,
    D, D, F, M, M, F, M, M, M, F, D, D, D, D, D, F, F, D, D, D,
    D, D, D, D, F, D, D, F, D, D, D, D, D, D, D, F, F, F, D, D,
    F, M, F, F, D, D, D, F, D, F, F, F, F, F, F, F, F, D, F, F,
    D, D, M, M, F, F, F, M, D, M, M, M, F, F, M, M, M, M, M, M,
    M, M, M, M, F, D, F, F, F, F, F, F, F, F, M, M, M, M, M, F,
    F, M, D, D, F, D, D, D, D, D, D, D, D, F, F, F, F, M, M, M,
    M, M, F, D, D, D, D, F, F, M, F, D, M, M, M, M, M, M, M, M,
    D, D, D, D, D, D, M, M, D, D, D, D, D, D, D, D, D, D, D, D,
    D, D, D, D, D, F, D, D, D, D, D, D, D, D, D, D, D, D, D, D,
    D, D, D, F, F, F, F, F, F, D, F, D, F, F, F, F, F, F, F, F,
    F, D, D, F, F, M, M, D, F, F, F, F, F, F, M, F, F, F, F, D,
    D, D, D, D, F, F, M, D, F, D, D, D, D, D, D, D, D, D, D, D,
    D, D, D, F, F, F, F, F, F, F, F, F, D, F, F, F, F, F, F, F,
    F, D, D, D, F, F, F, D, D, F, F, F, F, F, F, D, D, D, F, M,
    F, M, F, F, F, F, D, F, F, F, F, D, F, F, M, D, F, M, F, F,
    F, F, F, F, F, F, F, D, F, D, F, D, F, F, M, F, F, F, D, F,
    M, M, F, F, F, D, D, D, D, D, D, D, D, D, D, M, D, D, D, D,
    D, F, F, D, M, F, F, F, F, F, F, F, M, F, F, F, F, F,
];

/// Public code per tag, 16 tags per row. The native entries are `u32`.
#[rustfmt::skip]
const PUBLIC_CODES: [u16; ERROR_TAG_COUNT] = [
    0, 1, 237, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    15, 16, 17, 18, 19, 20, 23, 171, 24, 27, 28, 29, 270, 380, 386, 436,
    516, 32, 33, 35, 36, 406, 407, 465, 178, 293, 42, 43, 514, 45, 44, 242,
    370, 46, 202, 296, 50, 385, 532, 173, 395, 210, 515, 52, 53, 54, 55, 123,
    193, 56, 179, 460, 176, 183, 57, 186, 58, 393, 394, 61, 62, 64, 65, 66,
    67, 187, 396, 399, 70, 294, 211, 314, 315, 212, 213, 71, 216, 72, 191, 215,
    177, 531, 74, 174, 75, 432, 250, 245, 76, 77, 78, 267, 218, 175, 79, 80,
    81, 82, 83, 84, 85, 86, 170, 180, 200, 259, 87, 88, 417, 437, 89, 90,
    91, 356, 104, 105, 208, 426, 106, 243, 107, 109, 111, 112, 113, 114, 163, 409,
    410, 120, 281, 280, 197, 127, 378, 128, 217, 374, 130, 125, 181, 182, 194, 339,
    352, 131, 132, 133, 288, 134, 135, 136, 137, 138, 139, 338, 140, 141, 266, 372,
    373, 364, 365, 366, 367, 368, 494, 497, 498, 502, 522, 207, 277, 169, 503, 145,
    146, 147, 148, 420, 421, 513, 377, 162, 164, 165, 219, 520, 521, 424, 357, 358,
    411, 223, 224, 225, 226, 227, 228, 427, 428, 526, 527, 525, 528, 533, 535, 536,
    539, 534, 221, 229, 222, 230, 231, 232, 233, 234, 235, 236, 239, 240, 256, 540,
    404, 457, 469, 446, 461, 462, 463, 464, 447, 265, 257, 488, 475, 480, 537, 538,
    476, 419, 440, 258, 261, 264, 119, 263, 274, 289, 295, 297, 334, 298, 299, 308,
    305, 300, 301, 307, 302, 303, 304, 306, 477, 478, 479, 253, 254, 255, 275, 276,
    279, 317, 318, 319, 321, 322, 323, 324, 342, 392, 346, 353, 523, 354, 292, 309,
    310, 311, 337, 345, 347, 369, 518, 519, 327, 328, 329, 330, 391, 545, 546, 547,
    548, 371, 331, 332, 333, 348, 336, 340, 341, 359, 360, 361, 362, 375, 355, 413,
    414, 415, 376, 379, 381, 382, 405, 433, 434, 429, 383, 504, 282, 458, 459, 290,
    384, 387, 389, 388, 412, 541, 509, 510, 511, 512, 397, 398, 400, 401, 402, 403,
    418, 422, 423, 425, 431, 430, 435, 438, 444, 445, 448, 449, 451, 453, 454, 455,
    524, 456, 482, 466, 467, 468, 470, 471, 473, 483, 486, 501, 489, 490, 491, 492,
    493, 474, 481, 484, 485, 487, 499, 495, 496, 505, 506, 507, 517, 529, 530, 542,
    543, 544,
];

/// The arm of the three converter copies for a native error tag.
/// The native dispatch has no range check, so a tag above 417 reads past the
/// tables. It has no defined reply here.
pub fn error_reply_class(tag: u16) -> Option<ErrorReplyClass> {
    CLASSES.get(usize::from(tag)).copied()
}

/// The `u32` returned by `0x46f3210` (`movzx eax, word [rdi]` and a load from
/// `0x7de728`). The 418 codes are distinct and lie in `0..=548`.
pub fn public_error_code(tag: u16) -> Option<u32> {
    PUBLIC_CODES.get(usize::from(tag)).copied().map(u32::from)
}

/// A converted error and whether the converter forced `LazyLock<StaticConfig>`.
/// The force runs the initializer only when the `Once` at `0x64f0710` is not
/// yet complete. Either way the converter reads no field of the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorReply {
    pub text: String,
    pub forces_static_config: bool,
}

/// Convert one native error. `flag` is the byte the caller passes in `edx`.
/// Only its low byte is tested (`test bpl, bpl`). `display` supplies the full
/// text of `0x46ef710` and is not called for masked tags. It returns None
/// when the caller cannot render the payload. The native `to_string` cannot
/// fail for valid payloads; a formatter error would panic at
/// `library/alloc/src/string.rs:2916:14`.
pub fn error_reply(
    tag: u16,
    flag: u8,
    display: impl FnOnce() -> Option<String>,
) -> Option<ErrorReply> {
    Some(match error_reply_class(tag)? {
        D => ErrorReply {
            text: display()?,
            forces_static_config: false,
        },
        F => ErrorReply {
            text: display()?,
            forces_static_config: flag != 0,
        },
        M => ErrorReply {
            text: format!("{MASKED_PREFIX}{}{MASKED_SUFFIX}", public_error_code(tag)?),
            forces_static_config: true,
        },
    })
}

/// Convert an error whose Display arm writes one static string, as for
/// `DispatchError::Rejected`. Tags whose text needs arguments return None
/// unless they are masked, because a masked reply never renders them.
pub fn static_error_reply(tag: u16, flag: u8) -> Option<ErrorReply> {
    error_reply(tag, flag, || {
        arguments(tag)?
            .is_empty()
            .then(|| known_wire_error_text(tag).map(str::to_owned))?
    })
}

/// The text `0x44a61d0` makes of a binary64 quantity. It formats the value
/// with template `0x459898`, which is `{:.10}`, and then drops final `0`
/// bytes while the text does not end in `.0`. A text that is then exactly
/// `-0.0` becomes `0.0`. NaN gives `NaN` for either sign.
pub fn quantity_text(value: f64) -> String {
    let mut text = format!("{value:.10}");
    while text.ends_with('0') && !text.ends_with(".0") {
        text.pop();
    }
    if text == "-0.0" {
        // 0x44a6268 allocates a replacement. The JSON writer frees it with size 3.
        return "0.0".to_owned();
    }
    text
}

/// The 0x30-byte status at +8 of a successful 0x70-byte order item (word
/// 0x1a2 at +0). Tags 0 and 1 are written only by the four status writers
/// `0x2d3abc0`, `0x2d3aeb0` and their timed copies `0x5a22c10`, `0x5a22910`;
/// 18 call sites place their output in an item. Floating-point fields
/// compare by bit pattern, the way `0x420ca80` copies them.
/// Evidence: `research/work-items/RE-010-node115-order-status-writers`.
#[derive(Clone, Copy, Debug)]
pub enum OrderStatus {
    /// Tag 0: `totalSz` at +0x18, `avgPx` at +0x20 and the order ID at +0x28.
    Filled {
        total_size: f64,
        average_price: f64,
        order_id: u64,
        client_order_id: Option<[u8; 16]>,
    },
    /// Tag 1: the order ID at +0x18.
    Resting {
        order_id: u64,
        client_order_id: Option<[u8; 16]>,
    },
    /// Tag 2, stored directly by the order consumers.
    WaitingForFill,
    /// Tag 3, stored directly by the order consumers.
    WaitingForTrigger,
}

/// Items of a `normalTpsl` group (grouping 1) whose parent order was placed:
/// the parent's status, then one item per child row in row order. A failed
/// child keeps its error in place and the later children are still placed.
///
/// Evidence: `research/work-items/RE-010-node115-order-waiting-statuses`
/// (consumer `0x2c28f20`, perp and spot child loops).
pub fn normal_tpsl_items(
    parent: OrderStatus,
    parent_rests: bool,
    children: impl IntoIterator<Item = Result<(), u16>>,
) -> Vec<Result<OrderStatus, u16>> {
    let child = OrderStatus::tpsl_child(parent_rests);
    std::iter::once(Ok(parent))
        .chain(children.into_iter().map(|placed| placed.map(|()| child)))
        .collect()
}

/// Items of a `positionTpsl` group (grouping 2): `WaitingForTrigger` for each
/// placed order (`0x2c29a4d` perp, `0x2c29ee6` spot). The first failed
/// placement ends the group: the consumer cancels the orders placed before it,
/// places no later row and returns that error as the only item.
pub fn position_tpsl_items(
    placements: impl IntoIterator<Item = Result<(), u16>>,
) -> Vec<Result<OrderStatus, u16>> {
    let mut items = Vec::new();
    for placed in placements {
        match placed {
            Ok(()) => items.push(Ok(OrderStatus::WaitingForTrigger)),
            Err(error) => return vec![Err(error)],
        }
    }
    items
}

/// Error word of a TP/SL group without a first order: a `normalTpsl` group
/// with no row or a first row of tag 2 (`0x2c2991b` perp, `0x2c29d7a` spot)
/// and a `positionTpsl` group with no row (`0x2c2a267`, `0x2c2a852`). The
/// consumer stores the same word for an empty batch (`0x2c292bc`).
pub const EMPTY_TPSL_GROUP: u16 = 0x6e;

/// Items of a `normalTpsl` group (grouping 1). `parent` is `None` when the
/// group yields no row, else the parent's placement: its status and whether it
/// rests (payload byte +0x51), or its error. A failed parent is the only item
/// and no child is placed (`jne 0x2c2b007` at `0x2c2a54f` perp,
/// `jne 0x2c2b36c` at `0x2c2ab2d` spot). A placed parent continues as
/// [`normal_tpsl_items`].
///
/// Evidence: `research/work-items/RE-010-node115-order-waiting-statuses`.
pub fn normal_tpsl_group(
    parent: Option<Result<(OrderStatus, bool), u16>>,
    children: impl IntoIterator<Item = Result<(), u16>>,
) -> Vec<Result<OrderStatus, u16>> {
    match parent {
        None => vec![Err(EMPTY_TPSL_GROUP)],
        Some(Err(error)) => vec![Err(error)],
        Some(Ok((parent, rests))) => normal_tpsl_items(parent, rests, children),
    }
}

/// Items of a `positionTpsl` group (grouping 2) with `rows` rows:
/// [`EMPTY_TPSL_GROUP`] alone when it has none, else [`position_tpsl_items`].
/// A first row of tag 2 ends the loop before any placement, so the items are
/// empty.
pub fn position_tpsl_group(
    rows: usize,
    placements: impl IntoIterator<Item = Result<(), u16>>,
) -> Vec<Result<OrderStatus, u16>> {
    if rows == 0 {
        return vec![Err(EMPTY_TPSL_GROUP)];
    }
    position_tpsl_items(placements)
}

impl OrderStatus {
    /// The writers' tag choice: tag 0 when the placement has a fill summary
    /// (`totalSz`, `avgPx`), otherwise tag 1 with the order ID alone. Both
    /// copy the 17-byte optional client order ID from placement +0x40.
    pub fn placed(
        order_id: u64,
        client_order_id: Option<[u8; 16]>,
        fill: Option<(f64, f64)>,
    ) -> Self {
        match fill {
            Some((total_size, average_price)) => Self::Filled {
                total_size,
                average_price,
                order_id,
                client_order_id,
            },
            None => Self::Resting {
                order_id,
                client_order_id,
            },
        }
    }

    /// Status of a `normalTpsl` child order placed after its parent. The
    /// consumers store `3 ^ rests` (`0x2c2b42f` perp, `0x2c2b7fb` spot), where
    /// `rests` is byte +0x51 of the parent's placement payload: tag 2 when the
    /// parent rests, tag 3 otherwise.
    pub const fn tpsl_child(parent_rests: bool) -> Self {
        if parent_rests {
            Self::WaitingForFill
        } else {
            Self::WaitingForTrigger
        }
    }

    /// The tag byte at +8 of the item.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Filled { .. } => 0,
            Self::Resting { .. } => 1,
            Self::WaitingForFill => 2,
            Self::WaitingForTrigger => 3,
        }
    }

    fn key(&self) -> (u8, u64, u64, u64, Option<[u8; 16]>) {
        match *self {
            Self::Filled {
                total_size,
                average_price,
                order_id,
                client_order_id,
            } => (
                0,
                total_size.to_bits(),
                average_price.to_bits(),
                order_id,
                client_order_id,
            ),
            Self::Resting {
                order_id,
                client_order_id,
            } => (1, order_id, 0, 0, client_order_id),
            Self::WaitingForFill => (2, 0, 0, 0, None),
            Self::WaitingForTrigger => (3, 0, 0, 0, None),
        }
    }
}

impl PartialEq for OrderStatus {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for OrderStatus {}

impl From<OrderStatus> for OrderStatusReply {
    /// `0x420ca80` on a successful item: it copies the tag and, for tags 0
    /// and 1, the client order ID and the fields at +0x20..+0x38 to +0x18.
    fn from(status: OrderStatus) -> Self {
        match status {
            OrderStatus::Filled {
                total_size,
                average_price,
                order_id,
                client_order_id,
            } => Self::Filled {
                total_size,
                average_price,
                order_id,
                client_order_id,
            },
            OrderStatus::Resting {
                order_id,
                client_order_id,
            } => Self::Resting {
                order_id,
                client_order_id,
            },
            OrderStatus::WaitingForFill => Self::WaitingForFill,
            OrderStatus::WaitingForTrigger => Self::WaitingForTrigger,
        }
    }
}

/// One order item reply, a 0x30-byte slot written by `0x420ca80`. The
/// optional client order ID of tags 0 and 1 is the tag byte at +1 and 16
/// bytes at +2, copied from +9 of the item result.
#[derive(Clone, Debug, PartialEq)]
pub enum OrderStatusReply {
    /// Item tag 0. `0x420ca80` copies +0x20, +0x28 and +0x30 of the result
    /// to +0x18 (`totalSz`), +0x20 (`avgPx`) and +0x28 (`oid`).
    Filled {
        total_size: f64,
        average_price: f64,
        order_id: u64,
        client_order_id: Option<[u8; 16]>,
    },
    /// Item tag 1. `0x420ca80` copies +0x20 of the result to +0x18 (`oid`).
    Resting {
        order_id: u64,
        client_order_id: Option<[u8; 16]>,
    },
    /// Item tag 2, copied from the byte at +8 of a successful item.
    WaitingForFill,
    /// Item tag 3, copied in the same way.
    WaitingForTrigger,
    /// Item tag 4: a failed item converted by copy `0x46de430`.
    Error(ErrorReply),
}

impl OrderStatusReply {
    /// The item tag at +0 of the 0x30-byte slot.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Filled { .. } => 0,
            Self::Resting { .. } => 1,
            Self::WaitingForFill => 2,
            Self::WaitingForTrigger => 3,
            Self::Error(_) => 4,
        }
    }
}

/// Success replies whose `0x36aec00` arm is established for a modelled
/// handler result. TWAP order results (tag 4) go through a callee that this
/// module does not model.
#[derive(Clone, Debug, PartialEq)]
pub enum SuccessReply {
    /// Tag 0, arm `0x36aed8e`: `0x3d72170` maps each item through `0x420ca80`.
    Order(Vec<OrderStatusReply>),
    /// Tag 1, arm `0x36aed20`: `0x3d3a360` maps a successful item to `None`
    /// (capacity word `0x8000000000000000`) and a failed one to its reply.
    Cancel(Vec<Option<ErrorReply>>),
    /// Tag 14, arm `0x36aef1f`: only the tag byte.
    Default,
    /// Tag 2, arm `0x36aec40`: the 20 bytes at +1.
    VaultCreated(Address),
    /// Tag 7, arm `0x36aec40`: the 20 bytes at +1.
    SubAccountCreated(Address),
    /// Tag 5, arm `0x36aedf1`. A nested word 0x1a2 at +0x10 is success.
    /// Otherwise the nested error goes through copy `0x46de430` with the
    /// same flag byte.
    TwapCancel(Option<ErrorReply>),
    /// Tag 10, arm `0x36aed14`: the byte at +1.
    DigestVote { selected: bool },
    /// Tag 11, arm `0x36aeddc`: the 32 bytes at +1.
    ProposalCreated([u8; 32]),
}

impl SuccessReply {
    /// The reply tag `0x36aec00` stores at +0, equal to its input tag.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::Order(_) => 0,
            Self::Cancel(_) => 1,
            Self::Default => DEFAULT_REPLY_TAG,
            Self::VaultCreated(_) => 2,
            Self::SubAccountCreated(_) => 7,
            Self::TwapCancel(_) => 5,
            Self::DigestVote { .. } => 10,
            Self::ProposalCreated(_) => 11,
        }
    }

    /// The `type` value of the JSON form.
    pub fn type_name(&self) -> &'static str {
        SUCCESS_TYPE_NAMES[self.tag() as usize]
    }

    /// Project a handler result. Returns None for forwarded calls and for
    /// results whose arm is not modelled.
    pub fn from_result<R>(result: &HandlerResult<R>, flag: u8) -> Option<Self> {
        Some(match result {
            HandlerResult::Success => Self::Default,
            HandlerResult::OrderRejected(tag) => Self::Order(vec![OrderStatusReply::Error(
                static_error_reply(*tag, flag)?,
            )]),
            HandlerResult::Orders(items) => Self::Order(
                items
                    .iter()
                    .map(|item| match item {
                        Ok(status) => Some(OrderStatusReply::from(*status)),
                        Err(tag) => static_error_reply(*tag, flag).map(OrderStatusReply::Error),
                    })
                    .collect::<Option<_>>()?,
            ),
            HandlerResult::VaultCreated(address) => Self::VaultCreated(*address),
            HandlerResult::SubAccountCreated(address) => Self::SubAccountCreated(*address),
            HandlerResult::TwapCancelRejected(tag) => {
                Self::TwapCancel(Some(static_error_reply(*tag, flag)?))
            }
            HandlerResult::DigestVote { selected } => Self::DigestVote {
                selected: *selected,
            },
            HandlerResult::ProposalCreated(id) => Self::ProposalCreated(*id),
            HandlerResult::TwapOrderRejected(_) | HandlerResult::Forwarded(_) => return None,
        })
    }
}

/// The JSON form of a reply, as written by the serde_json writer `0x59227c0`
/// and the success writer `0x4d8e0a0`. Every `SuccessReply` variant has a
/// data writer model; None means only that serialization failed.
pub fn response_json(reply: Result<&SuccessReply, &ErrorReply>) -> Option<String> {
    let success = match reply {
        Err(error) => return serde_json::to_string(&SignedActionResult::Err(&error.text)).ok(),
        Ok(success) => success,
    };
    let body = match success {
        SuccessReply::Default => ActionSuccess::Default,
        SuccessReply::DigestVote { selected } => ActionSuccess::ValidatorVote(*selected),
        SuccessReply::Order(items) => ActionSuccess::Order(Statuses {
            statuses: items
                .iter()
                .map(|item| match *item {
                    OrderStatusReply::Filled {
                        total_size,
                        average_price,
                        order_id,
                        client_order_id,
                    } => OrderItem::Filled {
                        total_sz: total_size,
                        avg_px: average_price,
                        oid: order_id,
                        cloid: client_order_id,
                    },
                    OrderStatusReply::Resting {
                        order_id,
                        client_order_id,
                    } => OrderItem::Resting {
                        oid: order_id,
                        cloid: client_order_id,
                    },
                    OrderStatusReply::WaitingForFill => OrderItem::WaitingForFill,
                    OrderStatusReply::WaitingForTrigger => OrderItem::WaitingForTrigger,
                    OrderStatusReply::Error(ref error) => OrderItem::Error(&error.text),
                })
                .collect(),
        }),
        SuccessReply::Cancel(items) => ActionSuccess::Cancel(Statuses {
            statuses: items
                .iter()
                .map(|item| match item {
                    None => CancelItem::Success,
                    Some(error) => CancelItem::Error(&error.text),
                })
                .collect(),
        }),
        SuccessReply::VaultCreated(address) => ActionSuccess::CreateVault(*address),
        SuccessReply::SubAccountCreated(address) => ActionSuccess::CreateSubAccount(*address),
        SuccessReply::ProposalCreated(id) => ActionSuccess::GovernanceProposal(*id),
        SuccessReply::TwapCancel(error) => ActionSuccess::TwapCancel(TwapCancelStatus {
            status: match error {
                None => CancelItem::Success,
                Some(error) => CancelItem::Error(&error.text),
            },
        }),
    };
    serde_json::to_string(&SignedActionResult::Ok(body)).ok()
}

/// Records `0x64b6678` (`ok`, 0) and `0x64b66a0` (`err`, 1).
#[derive(Serialize)]
#[serde(tag = "status", content = "response", rename_all = "lowercase")]
enum SignedActionResult<'a> {
    Ok(ActionSuccess<'a>),
    Err(&'a str),
}

/// The modelled subset of the 15 `FActionSuccess` variants: tags 0, 1, 2, 5,
/// 7, 10, 11 and 14.
#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
enum ActionSuccess<'a> {
    Order(Statuses<OrderItem<'a>>),
    Cancel(Statuses<CancelItem<'a>>),
    /// Tag 10: `0x5079cc0` writes `true` or `false` from bit 0 of the byte at +1.
    ValidatorVote(bool),
    Default,
    /// Tag 2: `0x506d150` writes the 20 bytes at +1 through `0x4e1c250` as
    /// `0x` and 40 lowercase hex digits.
    CreateVault(#[serde(serialize_with = "prefixed_hex")] [u8; 20]),
    /// Tag 7: the same writer as tag 2.
    CreateSubAccount(#[serde(serialize_with = "prefixed_hex")] [u8; 20]),
    /// Tag 11: `0x5073b20` writes the 32 bytes at +1 as `0x` and 64 lowercase
    /// hex digits.
    GovernanceProposal(#[serde(serialize_with = "prefixed_hex")] [u8; 32]),
    /// Tag 5: `0x5098c90` hands the optional error String at +8 to `0x5184170`.
    TwapCancel(TwapCancelStatus<'a>),
}

/// `0x5184170`: one `status` field, written like a cancel item.
#[derive(Serialize)]
struct TwapCancelStatus<'a> {
    status: CancelItem<'a>,
}

/// `0x518a360` and `0x518a710`: one `statuses` field.
#[derive(Serialize)]
struct Statuses<T> {
    statuses: Vec<T>,
}

/// `0x51899c0`. Filled writes `totalSz` and `avgPx` through `0x507efc0`,
/// `oid` through `0x5077210` and, when the byte at +1 is set, `cloid`
/// through `0x507edc0` as `0x` and 32 lowercase hex digits.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum OrderItem<'a> {
    #[serde(rename_all = "camelCase")]
    Filled {
        #[serde(serialize_with = "quantity")]
        total_sz: f64,
        #[serde(serialize_with = "quantity")]
        avg_px: f64,
        oid: u64,
        #[serde(skip_serializing_if = "Option::is_none", serialize_with = "cloid_hex")]
        cloid: Option<[u8; 16]>,
    },
    Resting {
        oid: u64,
        #[serde(skip_serializing_if = "Option::is_none", serialize_with = "cloid_hex")]
        cloid: Option<[u8; 16]>,
    },
    WaitingForFill,
    WaitingForTrigger,
    Error(&'a str),
}

/// `0x57cdcf0`: the text of `0x44a61d0` as a JSON string.
fn quantity<S: serde::Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&quantity_text(*value))
}

/// `0x507edc0`: `null` for an absent ID, which the item writer never reaches.
fn cloid_hex<S: serde::Serializer>(
    value: &Option<[u8; 16]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let Some(bytes) = value else {
        return serializer.serialize_none();
    };
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(34);
    text.push_str("0x");
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    serializer.serialize_str(&text)
}

/// `0x506d150` and `0x5073b20`: `0x` and two lowercase hex digits per byte,
/// in memory order, through `0x4e1c250`.
fn prefixed_hex<S: serde::Serializer, const N: usize>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 + 2 * N);
    text.push_str("0x");
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 15)]));
    }
    serializer.serialize_str(&text)
}

/// `0x51837d0`: `"success"` for the capacity niche, else `{"error":..}`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum CancelItem<'a> {
    Success,
    Error(&'a str),
}
