//! EVM visitor types whose dyn serde::de::Expected vtables node #115 keeps; the 28 texts are read from the 114 node slots.
use core::fmt;
use serde_core::de::{Expected, Visitor};

macro_rules! visitor {
    ($t:ident, $s:literal, $f:ident) => {
        pub struct $t;
        impl<'de> Visitor<'de> for $t {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str($s)
            }
        }
        #[inline(never)]
        pub fn $f() -> &'static dyn Expected {
            &$t
        }
    };
}

visitor!(EvmBlockWireEnumVisitor, "enum EvmBlockWire", expected_0);
visitor!(EvmDbSerdeEnumVisitor, "enum EvmDbSerde", expected_1);
visitor!(ReadPrecompileResultEnumVisitor, "enum ReadPrecompileResult", expected_2);
visitor!(TransactionWireEnumVisitor, "enum TransactionWire", expected_3);
visitor!(TxTypeWireEnumVisitor, "enum TxTypeWire", expected_4);
visitor!(BlockBodyWireVisitor, "struct BlockBodyWire", expected_5);
visitor!(EvmEscrowLimitsVisitor, "struct EvmEscrowLimits", expected_6);
visitor!(EvmStateVisitor, "struct EvmState", expected_7);
visitor!(EvmTxLookupVisitor, "struct EvmTxLookup", expected_8);
visitor!(EvmUserStateVisitor, "struct EvmUserState", expected_9);
visitor!(HyperEvmVisitor, "struct HyperEvm", expected_10);
visitor!(L1ToEvmErc20TransferVisitor, "struct L1ToEvmErc20Transfer", expected_11);
visitor!(L1ToEvmNativeTokenTransferVisitor, "struct L1ToEvmNativeTokenTransfer", expected_12);
visitor!(ReadPrecompileInputVisitor, "struct ReadPrecompileInput", expected_13);
visitor!(ReceiptWireVisitor, "struct ReceiptWire", expected_14);
visitor!(SealedBlockWireVisitor, "struct SealedBlockWire", expected_15);
visitor!(SealedHeaderWireVisitor, "struct SealedHeaderWire", expected_16);
visitor!(SendToEvmDataVisitor, "struct SendToEvmData", expected_17);
visitor!(SignedAuthorizationWireVisitor, "struct SignedAuthorizationWire", expected_18);
visitor!(SystemTxWireVisitor, "struct SystemTxWire", expected_19);
visitor!(TransactionSignedWireVisitor, "struct TransactionSignedWire", expected_20);
visitor!(TxEip1559WireVisitor, "struct TxEip1559Wire", expected_21);
visitor!(TxEip2930WireVisitor, "struct TxEip2930Wire", expected_22);
visitor!(TxEip4844WireVisitor, "struct TxEip4844Wire", expected_23);
visitor!(TxEip7702WireVisitor, "struct TxEip7702Wire", expected_24);
visitor!(TxLegacyWireVisitor, "struct TxLegacyWire", expected_25);
visitor!(EvmDbSerdeNoEvmDbVariantVisitor, "struct variant EvmDbSerde::NoEvmDb", expected_26);
visitor!(ReadPrecompileResultOkVariantVisitor, "struct variant ReadPrecompileResult::Ok", expected_27);

fn main() {
    let all: [fn() -> &'static dyn Expected; 28] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13, expected_14, expected_15, expected_16, expected_17, expected_18, expected_19, expected_20, expected_21, expected_22, expected_23, expected_24, expected_25, expected_26, expected_27];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
