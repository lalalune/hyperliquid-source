# Node #115 spot balance value fold (partial)

Independently authored Rust (MIT) for the SpotClearinghouse spot balance
value fold of Linux x86-64 hl-node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
FDE 0x3bf4cb0..0x3bf4f9f (751 B). Not byte-identical; see
research/work-items/RE-007-node115-risk-spot-value-fold.

The original comparison above used stand-ins. The current fold in
src/main.rs calls src/price.rs for #115 0x3bf61d0. PriceOps supplies
market prices, combination and amount conversion. ext now only models the
report boundary. The other_get and other_sum functions retain extra callers
for compiler experiments. See research/work-items/RE-007-node115-part-risk-26-proof
for the current comparison, layout gaps and offline tests.
