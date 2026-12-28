#[derive(serde::Serialize)]
pub enum QuorumStatus<T> { Q(T), N }
type Pretty<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
macro_rules! write_vote {
    ($name:ident, $value:ty) => {
        pub fn $name(q: &QuorumStatus<$value>, s: &mut Pretty<'_>) -> serde_json::Result<()> {
            serde::Serialize::serialize(q, s)
        }
    };
}
write_vote!(by_user, DepositVote);
write_vote!(by_destination, WithdrawalVote);
write_vote!(by_digest, H256);
write_vote!(no_value, ());
