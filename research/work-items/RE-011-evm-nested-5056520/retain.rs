type W = serde_json::Serializer<&'static mut Vec<u8>>;
type Results = Calls<ReadPrecompileInput,ReadPrecompileResult>;
#[used] static OUTER: fn(&'static mut W, Iter<'static,Address,Results>) -> serde_json::Result<()> = serde::Serializer::collect_seq;
#[used] static INNER: fn(&'static mut W, Iter<'static,ReadPrecompileInput,ReadPrecompileResult>) -> serde_json::Result<()> = serde::Serializer::collect_seq;
