//! Spot placement routing at 0x22e7ad0 on Linux node #115.
//! RE-010-node115-exchange-spot-routing.
use crate::{
    orchestrator::Exchange,
    placement::{Placement, PlacementRequest},
    placement_accounts::AccountMarket,
    spot_borrow::{SpotBorrowContext, SpotBorrowPlan, SpotBorrowRisk},
    trading::OrderError,
};
use action_dispatch::{
    account_preparation::Book,
    selection::{Admission, DispatchError, HandlerContext},
};
use node115_assets::{OverflowSink, SpotAsset, Token};

pub struct SpotRouting<'a, B, R, S> {
    pub handler: &'a mut HandlerContext,
    pub book: &'a mut B,
    pub risk: &'a mut R,
    pub sink: &'a mut S,
    /// A present vector can be empty. Absence is the signed minimum
    /// sentinel at 0x22e7b12. Other negative capacities are invalid.
    pub extra_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpotRoute {
    Ordinary {
        flag: bool,
    },
    Adjusted {
        base: Token,
        quote: Token,
        required: u64,
    },
}

impl Exchange {
    /// Dispatch at the two call boundaries, 0x2c3b470 and 0x2c31c70.
    /// The adjusted closure owns the replacement row for this call only.
    pub fn route_spot_order<B: Book, R: SpotBorrowRisk, S: OverflowSink, T>(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        inputs: SpotRouting<'_, B, R, S>,
        operation: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &HandlerContext,
            &mut B,
            &PlacementRequest<'_, SpotAsset>,
            SpotRoute,
        ) -> Result<T, OrderError>,
        diagnostic: impl FnOnce(&Admission<'_>, &HandlerContext, u32),
    ) -> Result<T, OrderError> {
        let SpotRouting {
            handler,
            book,
            risk,
            sink,
            extra_present,
        } = inputs;
        let plan = if extra_present {
            SpotAsset::preprocess(request, self, admission.accounts, handler)?;
            self.spot_borrow_plan(
                request.order,
                SpotBorrowContext {
                    user: request.user,
                    handler,
                    accounts: admission.accounts,
                    book,
                },
                risk,
                sink,
            )?
        } else {
            SpotBorrowPlan::Ordinary { flag: false }
        };
        let SpotBorrowPlan::Adjusted {
            order,
            base,
            quote,
            required,
        } = plan
        else {
            // Tag three discards the query error and clears the flag.
            let flag = matches!(plan, SpotBorrowPlan::Ordinary { flag: true });
            return operation(
                self,
                admission,
                handler,
                book,
                request,
                SpotRoute::Ordinary { flag },
            );
        };
        let adjusted = PlacementRequest {
            order: &order,
            ..*request
        };
        let result = operation(
            self,
            admission,
            handler,
            book,
            &adjusted,
            SpotRoute::Adjusted {
                base,
                quote,
                required,
            },
        );
        if matches!(
            result,
            Err(OrderError::Status(0x1a3) | OrderError::SpotSettlement(_))
        ) {
            // 0x2c74c60 updates both fields before reporting diagnostic nine.
            handler
                .borrow_lend
                .as_mut()
                .ok_or(OrderError::InvalidLayout)?
                .enabled = false;
            self.outcome.affected.insert(request.user);
            if !admission.is_restricted(&request.user) {
                admission.accounts.added_restrictions.insert(request.user);
            }
            diagnostic(admission, handler, 9);
            return Err(OrderError::AccountState(DispatchError::BorrowLend(12)));
        }
        result
    }

    /// Run ordinary account preparation and restoration only for the
    /// original row. The adjusted operation has its own settlement path.
    pub fn place_spot_in_account<B: Book, R: SpotBorrowRisk, S: OverflowSink>(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        admission: &mut Admission<'_>,
        inputs: SpotRouting<'_, B, R, S>,
        operation: impl FnOnce(
            &mut Self,
            &mut Admission<'_>,
            &HandlerContext,
            &mut B,
            &PlacementRequest<'_, SpotAsset>,
            SpotRoute,
        ) -> Result<Placement<SpotAsset>, OrderError>,
        diagnostic: impl FnOnce(&Admission<'_>, &HandlerContext, u32),
    ) -> Result<Placement<SpotAsset>, OrderError> {
        self.route_spot_order(
            request,
            admission,
            inputs,
            |ex, gate, handler, book, row, route| match route {
                SpotRoute::Ordinary { .. } => {
                    ex.with_placement_account(row, gate, handler, book, |ex, gate, book| {
                        operation(ex, gate, handler, book, row, route)
                    })
                }
                SpotRoute::Adjusted { .. } => operation(ex, gate, handler, book, row, route),
            },
            diagnostic,
        )
    }
}
