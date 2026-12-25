//! The ready path from the userRole cache poll to HTTP response variant 33.
use crate::handler::InfoHttpResponse;
use crate::response::extended::UserRoleReply;
use crate::role_cache::{CalendarTime, RoleCache};
use crate::router::HTTP_STATUS_OK;
use std::future::Future;

impl UserRoleReply {
    fn cache_value(self) -> [u8; 21] {
        // The native unit variants only define the tag.
        let mut bytes = [0; 21];
        bytes[0] = match self {
            Self::Missing => 0,
            Self::User => 1,
            Self::Agent { user } => {
                bytes[1..].copy_from_slice(&user);
                2
            }
            Self::Vault => 3,
            Self::SubAccount { master } => {
                bytes[1..].copy_from_slice(&master);
                4
            }
        };
        bytes
    }

    fn from_cache_value(bytes: [u8; 21]) -> Option<Self> {
        let address = || bytes[1..].try_into().unwrap();
        Some(match bytes[0] {
            0 => Self::Missing,
            1 => Self::User,
            2 => Self::Agent { user: address() },
            3 => Self::Vault,
            4 => Self::SubAccount { master: address() },
            _ => return None,
        })
    }
}

impl RoleCache {
    /// Serve a decoded userRole request using a typed asynchronous state read.
    /// The read can call [crate::user_role::fresh_role] on its state guard.
    /// A cache hit skips the read. Pending stays inside the future (0x29765ab).
    /// None locally rejects an invalid ready tag supplied via raw cache insertion.
    pub async fn user_role_response<F: Future<Output = UserRoleReply>>(
        &self,
        key: [u8; 20],
        now: CalendarTime,
        lookup: impl FnOnce([u8; 20]) -> F,
    ) -> Option<InfoHttpResponse> {
        let raw = self
            .request(
                key,
                now,
                |user| async move { lookup(user).await.cache_value() },
            )
            .await;
        let reply = UserRoleReply::from_cache_value(raw)?;
        Some(InfoHttpResponse {
            status: HTTP_STATUS_OK,
            body: reply.to_json(),
        })
    }
}
