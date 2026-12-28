// SPDX-License-Identifier: MIT
// Local to rustc 1.95.0's post-ThinLTO freeze writer lowered by LLVM 23.1.5.
// Leave spill, coalescing and all code generation to the greedy allocator.
#include "llvm/CodeGen/MachineFunction.h"
#include "llvm/CodeGen/MachineRegisterInfo.h"
#include "llvm/CodeGen/Passes.h"
#include "llvm/CodeGen/RegAllocRegistry.h"
using namespace llvm;

static bool prefer(const TargetRegisterInfo &target,
                   const MachineRegisterInfo &info, Register reg) {
    if (!info.getMF().getName().contains("7OutcomeNCNvBK_9w_4fcb5900EB4_"))
        return true;
    StringRef name;
    switch (reg.virtRegIndex()) {
    case 15: name = "R12"; break;  // seconds at acquisition
    case 16: name = "EBP"; break;  // nanoseconds
    case 344: name = "R13"; break; // receipt cursor
    case 346: name = "R12"; break; // remaining count
    case 28: name = "RBX"; break;  // next item during unwind
    case 51: name = "RBX"; break;  // scheduled height
    default: return true;
    }
    for (unsigned k = 1; k < target.getNumRegs(); ++k) {
        if (name == target.getName(k) && info.getRegClass(reg)->contains(k)) {
            // MachineFunction owns mutable MRI. The filter receives a const view.
            const_cast<MachineRegisterInfo &>(info).setSimpleHint(reg, Register(k));
            return true;
        }
    }
    report_fatal_error("unexpected writer register class");
}

static RegisterRegAlloc writer("freeze-prefs", "Freeze writer allocation hints", [] {
    return createGreedyRegisterAllocator(prefer);
});
