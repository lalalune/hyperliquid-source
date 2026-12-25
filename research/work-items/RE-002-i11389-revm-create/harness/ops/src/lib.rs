//! CREATE and CREATE2 written again after `revm_interpreter::instructions::contract::create` of revm-interpreter 41.0.0
//! (MIT, see REVM-INTERPRETER-LICENSE-MIT), with the fork test bound to a variable.
#![forbid(unsafe_code)]

pub mod create {
    use core::{hint::black_box, marker::PhantomData};
    use revm::context_interface::CreateScheme;
    use revm::interpreter::{as_usize_or_fail, check, gas, popn, require_non_staticcall, state_gas};
    use revm::interpreter::{
        interpreter_action::FrameInput,
        interpreter_types::{InputsTr, InterpreterTypes, LoopControl, MemoryTr, RuntimeFlag, StackTr},
        CreateInputs, Host, InstructionContext, InstructionResult, InterpreterAction,
    };
    use revm::primitives::{self, hardfork::SpecId, Bytes};

    pub fn create<const IS_CREATE2: bool, IT: InterpreterTypes, H: Host + ?Sized>(cx: InstructionContext<'_, H, IT>) -> Result<(), InstructionResult> {
        require_non_staticcall!(cx.interpreter);
        if IS_CREATE2 {
            check!(cx.interpreter, PETERSBURG);
        }
        popn!([value, code_offset, len], cx.interpreter);
        let len = as_usize_or_fail!(cx.interpreter, len);

        let mut code = Bytes::new();
        if len != 0 {
            // The crates.io source tests the fork in the `if` itself. Its false edge is then a block of its own and the
            // compiled test is `cmp 10; jb`; with a variable it is the node's `cmp 9; jbe`.
            let limit_initcode = cx.interpreter.runtime_flag.spec_id().is_enabled_in(SpecId::SHANGHAI);
            if limit_initcode {
                if len > cx.host.max_initcode_size() {
                    return Err(InstructionResult::CreateInitCodeSizeLimit);
                }
                gas!(cx.interpreter, cx.host.gas_params().initcode_cost(len));
            }
            let code_offset = as_usize_or_fail!(cx.interpreter, code_offset);
            cx.interpreter.resize_memory(cx.host.gas_params(), code_offset, len)?;
            code = Bytes::copy_from_slice(cx.interpreter.memory.slice_len(code_offset, len).as_ref());
        }

        let scheme = if IS_CREATE2 {
            popn!([salt], cx.interpreter);
            gas!(cx.interpreter, cx.host.gas_params().create2_cost(len));
            CreateScheme::Create2 { salt }
        } else {
            gas!(cx.interpreter, cx.host.gas_params().create_cost());
            CreateScheme::Create
        };
        if cx.host.is_amsterdam_eip8037_enabled() {
            state_gas!(cx.interpreter, cx.host.gas_params().create_state_gas());
        }

        // EIP-150: all but one 64th of the gas that is left goes to the new frame
        let mut gas_limit = cx.interpreter.gas.remaining();
        if cx.interpreter.runtime_flag.spec_id().is_enabled_in(SpecId::TANGERINE) {
            gas_limit = cx.host.gas_params().call_stipend_reduction(gas_limit);
        }
        gas!(cx.interpreter, gas_limit);

        let inputs = CreateInputs::new(cx.interpreter.input.target_address(), scheme, value, code, gas_limit, cx.interpreter.gas.reservoir());
        cx.interpreter.bytecode.set_action(InterpreterAction::NewFrame(FrameInput::Create(Box::new(inputs))));
        Err(InstructionResult::Suspend)
    }

    /// Boxes a zero-sized value. `Box::new` in this codegen unit then keeps its test for an empty layout until the
    /// branch weights are set, and the block for a failed allocation is laid out as in the node.
    #[inline(never)]
    pub fn boxed_marker<H>(n: usize) -> bool {
        black_box(Box::new(PhantomData::<H>));
        n > 256
    }
}
