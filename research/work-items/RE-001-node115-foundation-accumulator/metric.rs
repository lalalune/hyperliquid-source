#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq)]
pub enum Metric {
    CommittedBlocks,
    CommittedTxs,
    CommittedTxBytes,
    DroppedTxs,
    RpcRequestsRegistered,
    RpcRequestsSent,
    RoundQc,
    RoundTc,
    RoundCatchUp,
}

impl std::fmt::Display for Metric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CommittedBlocks => std::fmt::Display::fmt("CommittedBlocks", f),
            Self::CommittedTxs => std::fmt::Display::fmt("CommittedTxs", f),
            Self::CommittedTxBytes => std::fmt::Display::fmt("CommittedTxBytes", f),
            Self::DroppedTxs => std::fmt::Display::fmt("DroppedTxs", f),
            Self::RpcRequestsRegistered => std::fmt::Display::fmt("RpcRequestsRegistered", f),
            Self::RpcRequestsSent => std::fmt::Display::fmt("RpcRequestsSent", f),
            Self::RoundQc => std::fmt::Display::fmt("RoundQc", f),
            Self::RoundTc => std::fmt::Display::fmt("RoundTc", f),
            Self::RoundCatchUp => std::fmt::Display::fmt("RoundCatchUp", f),
        }
    }
}
