use node115_info_request_value::{InfoRequest, RequestValue};

/// Buffered content left after extracting the internal type tag.
/// Map entries have already been parsed and exclude the tag itself.
pub enum UnitContent<'a> {
    Map(&'a [(&'a str, RequestValue)]),
    Sequence(&'a [RequestValue]),
}

#[derive(Debug, PartialEq, Eq)]
pub enum UnitRequestError {
    /// Includes known requests that need a different field visitor.
    NotUnitTag,
    /// The unit visitor expects zero elements in the residual sequence.
    InvalidLength(usize),
}

/// Decode the fourteen fieldless requests from a canonical tag and its
/// remaining content. See #115 dispatch at 0x273ebc0 and visitor 0x1fd1cd0.
/// Extra map fields are ignored. This stage does not parse or validate JSON.
pub fn decode_unit_request(
    tag: &str,
    content: UnitContent<'_>,
) -> Result<InfoRequest<'static>, UnitRequestError> {
    let request = match tag {
        "outcomeMeta" => InfoRequest::OutcomeMeta,
        "exchangeStatus" => InfoRequest::ExchangeStatus,
        "maxMarketOrderNtls" => InfoRequest::MaxMarketOrderNtls,
        "spotPairDeployAuctionStatus" => InfoRequest::SpotPairDeployAuctionStatus,
        "perpDeployAuctionStatus" => InfoRequest::PerpDeployAuctionStatus,
        "validatorL1Votes" => InfoRequest::ValidatorL1Votes,
        "perpDexs" => InfoRequest::PerpDexs,
        "allPerpMetas" => InfoRequest::AllPerpMetas,
        "allBorrowLendReserveStates" => InfoRequest::AllBorrowLendReserveStates,
        "perpCategories" => InfoRequest::PerpCategories,
        "perpConciseAnnotations" => InfoRequest::PerpConciseAnnotations,
        "tokenConciseAnnotations" => InfoRequest::TokenConciseAnnotations,
        "gossipPriorityAuctionStatus" => InfoRequest::GossipPriorityAuctionStatus,
        "outcomeTemplates" => InfoRequest::OutcomeTemplates,
        _ => return Err(UnitRequestError::NotUnitTag),
    };
    if let UnitContent::Sequence(items) = content
        && !items.is_empty()
    {
        return Err(UnitRequestError::InvalidLength(items.len()));
    }
    Ok(request)
}
