// Lower the same post-ThinLTO module twice with rustc's own LLVM 22.
// Only the candidate delays a return-slot lifetime marker until its writer.
#include <llvm-c/Analysis.h>
#include <llvm-c/BitReader.h>
#include <llvm-c/Core.h>
#include <llvm-c/Support.h>
#include <llvm-c/Target.h>
#include <llvm-c/TargetMachine.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *why) {
    if (!ok) {
        fprintf(stderr, "check failed: %s\n", why);
        exit(1);
    }
}

static int has(LLVMValueRef value, const char *part) {
    return strstr(LLVMGetValueName(value), part) != NULL;
}

typedef struct {
    LLVMValueRef writer;
    LLVMValueRef start;
    unsigned starts, ends, outputs, loads, copies, geps;
    unsigned nblocks;
    LLVMBasicBlockRef *blocks;
    unsigned *seen;
    LLVMValueRef *reads;
} Slot;

// The only operations on this storage are its lifetime markers, pointer
// arithmetic, a single return destination, loads and memcpy sources.
static void inspect(Slot *s, LLVMValueRef ptr, int direct) {
    for (LLVMUseRef use = LLVMGetFirstUse(ptr); use; use = LLVMGetNextUse(use)) {
        LLVMValueRef user = LLVMGetUser(use);
        if (LLVMIsAGetElementPtrInst(user)) {
            ++s->geps;
            inspect(s, user, 0);
        } else if (user == s->writer) {
            require(direct && LLVMGetArgOperand(user, 0) == ptr, "return storage");
            ++s->outputs;
        } else if (LLVMIsACallInst(user) && has(LLVMGetCalledValue(user), "llvm.lifetime.")) {
            require(direct, "marker on derived pointer");
            if (has(LLVMGetCalledValue(user), ".start.")) {
                s->start = user;
                ++s->starts;
            } else {
                require(has(LLVMGetCalledValue(user), ".end."), "unknown marker");
                ++s->ends;
            }
        } else {
            s->reads = realloc(s->reads, sizeof(*s->reads) * (s->loads + s->copies + 1));
            require(s->reads != NULL, "read set");
            s->reads[s->loads + s->copies] = user;
            if (LLVMIsALoadInst(user)) {
                ++s->loads;
            } else {
                require(LLVMIsACallInst(user) && has(LLVMGetCalledValue(user), "llvm.memcpy.")
                        && LLVMGetArgOperand(user, 1) == ptr, "unexpected pointer use");
                ++s->copies;
            }
        }
    }
}

// Visit every reachable (block, state) pair. 0 is dead, 1 is live but
// unwritten, 2 means the return-slot invoke completed on its normal edge.
static void walk(Slot *s, LLVMBasicBlockRef b, unsigned state) {
    unsigned index = 0;
    while (index < s->nblocks && s->blocks[index] != b) ++index;
    require(index != s->nblocks, "foreign block");
    if (s->seen[index] & (1u << state)) return;
    s->seen[index] |= 1u << state;
    for (LLVMValueRef i = LLVMGetFirstInstruction(b); i; i = LLVMGetNextInstruction(i)) {
        if (i == s->start) state = 1;
        if (i == s->writer) require(state == 1, "return into dead storage");
        if (LLVMIsACallInst(i) && has(LLVMGetCalledValue(i), "llvm.lifetime.end.")
                && LLVMGetArgOperand(i, 0) == LLVMGetArgOperand(s->writer, 0)) state = 0;
        for (unsigned j = 0; j < s->loads + s->copies; ++j)
            if (i == s->reads[j]) require(state == 2, "read before return or after lifetime");
    }
    LLVMValueRef t = LLVMGetBasicBlockTerminator(b);
    for (unsigned i = 0; i < LLVMGetNumSuccessors(t); ++i) {
        LLVMBasicBlockRef dst = LLVMGetSuccessor(t, i);
        walk(s, dst, t == s->writer && dst == LLVMGetNormalDest(t) ? 2 : state);
    }
}

static void delay(LLVMValueRef reader, LLVMValueRef call, LLVMValueRef storage) {
    Slot s = {.writer = call, .nblocks = LLVMCountBasicBlocks(reader)};
    inspect(&s, storage, 1);
    require(s.starts == 1 && s.ends && s.outputs == 1 && s.loads && s.copies, "uses");
    s.blocks = calloc(s.nblocks, sizeof(*s.blocks));
    s.seen = calloc(s.nblocks, sizeof(*s.seen));
    require(s.blocks && s.seen, "block set");
    LLVMGetBasicBlocks(reader, s.blocks);
    walk(&s, LLVMGetEntryBasicBlock(reader), 0);
    LLVMContextRef ctx = LLVMGetModuleContext(LLVMGetGlobalParent(reader));
    LLVMBuilderRef builder = LLVMCreateBuilderInContext(ctx);
    LLVMInstructionRemoveFromParent(s.start);
    LLVMPositionBuilderBefore(builder, call);
    LLVMInsertIntoBuilder(builder, s.start);
    LLVMDisposeBuilder(builder);
    memset(s.seen, 0, s.nblocks * sizeof(*s.seen));
    walk(&s, LLVMGetEntryBasicBlock(reader), 0);
    printf("blocks %u, start %u, ends %u, geps %u, outputs %u, loads %u, copies %u\n",
           s.nblocks, s.starts, s.ends, s.geps, s.outputs, s.loads, s.copies);
    free(s.blocks);
    free(s.seen);
    free(s.reads);
}

static void specialize(LLVMValueRef reader) {
    unsigned changed = 0;
    for (LLVMBasicBlockRef b = LLVMGetFirstBasicBlock(reader); b; b = LLVMGetNextBasicBlock(b)) {
        LLVMValueRef call = LLVMGetBasicBlockTerminator(b);
        if (!LLVMIsAInvokeInst(call)) continue;
        LLVMValueRef callee = LLVMGetCalledValue(call);
        if (!has(callee, "5L1Map") || !has(callee, "11Deserialize")) continue;
        LLVMValueRef storage = LLVMGetArgOperand(call, 0);
        if (!LLVMIsAAllocaInst(storage)) continue;
        unsigned sret = LLVMGetEnumAttributeKindForName("sret", 4);
        require(LLVMGetCallSiteEnumAttribute(call, 1, sret) != NULL, "sret argument");
        for (LLVMUseRef use = LLVMGetFirstUse(storage); use; use = LLVMGetNextUse(use)) {
            LLVMValueRef user = LLVMGetUser(use);
            if (LLVMIsACallInst(user) && has(LLVMGetCalledValue(user), "llvm.lifetime.start.")
                    && LLVMGetInstructionParent(user) != b) {
                delay(reader, call, storage);
                ++changed;
                break;
            }
        }
    }
    require(changed == 1, "one cross-block map return slot");
}

// Keep object sections separate, as in the Rust emitted object, so compiler
// references remain ELF relocations. Both runs use the same section policy.
static void sections(LLVMModuleRef m) {
    for (LLVMValueRef f = LLVMGetFirstFunction(m); f; f = LLVMGetNextFunction(f)) {
        if (LLVMIsDeclaration(f) || (LLVMGetSection(f) && *LLVMGetSection(f))) continue;
        const char *name = LLVMGetValueName(f);
        size_t capacity = strlen(name) + 7;
        char *section = malloc(capacity);
        require(section != NULL, "section");
        snprintf(section, capacity, ".text.%s", name);
        LLVMSetSection(f, section);
        free(section);
    }
    unsigned index = 0;
    for (LLVMValueRef g = LLVMGetFirstGlobal(m); g; g = LLVMGetNextGlobal(g)) {
        if (LLVMIsDeclaration(g) || !LLVMIsGlobalConstant(g) ||
                (LLVMGetSection(g) && *LLVMGetSection(g))) continue;
        LLVMTypeRef t = LLVMGlobalGetValueType(g);
        int bytes = LLVMGetTypeKind(t) == LLVMArrayTypeKind &&
                    LLVMGetTypeKind(LLVMGetElementType(t)) == LLVMIntegerTypeKind;
        char section[80];
        snprintf(section, sizeof(section), "%s.l1v.%u", bytes ? ".rodata" : ".data.rel.ro", index++);
        LLVMSetSection(g, section);
    }
}

int main(int argc, char **argv) {
    require(argc == 4, "expected module.bc, control.o, candidate.o");
    LLVMInitializeNativeTarget();
    LLVMInitializeNativeAsmPrinter();
    LLVMInitializeNativeAsmParser();
    const char *args[] = {"l1vote", "-trap-unreachable", "-no-trap-after-noreturn"};
    LLVMParseCommandLineOptions(3, args, NULL);
    for (int run = 2; run <= 3; ++run) {
        char *error = NULL;
        LLVMMemoryBufferRef buf;
        LLVMModuleRef module;
        LLVMContextRef context = LLVMContextCreate();
        require(!LLVMCreateMemoryBufferWithContentsOfFile(argv[1], &buf, &error), "input");
        require(!LLVMParseBitcodeInContext2(context, buf, &module), "post-ThinLTO bitcode");
        LLVMDisposeMemoryBuffer(buf);
        const char *triple = LLVMGetTarget(module);
        require(strcmp(triple, "x86_64-unknown-linux-gnu") == 0, "target triple");
        LLVMTargetRef target;
        require(!LLVMGetTargetFromTriple(triple, &target, &error), "target");
        LLVMTargetMachineRef tm = LLVMCreateTargetMachine(target, triple, "x86-64", "",
                                  LLVMCodeGenLevelAggressive, LLVMRelocPIC, LLVMCodeModelSmall);
        unsigned readers = 0;
        for (LLVMValueRef f = LLVMGetFirstFunction(module); f; f = LLVMGetNextFunction(f)) {
            if (!LLVMIsDeclaration(f) && has(f, "12L1VoteStakes") && has(f, "7StrRead")
                    && has(f, "18deserialize_struct")) {
                ++readers;
                if (run == 3) specialize(f);
            }
        }
        require(readers == 1, "one StrRead reader");
        sections(module);
        require(!LLVMVerifyModule(module, LLVMPrintMessageAction, &error), "verified IR");
        require(!LLVMTargetMachineEmitToFile(tm, module, argv[run], LLVMObjectFile, &error), "emit");
        LLVMDisposeTargetMachine(tm);
        LLVMDisposeModule(module);
        LLVMContextDispose(context);
    }
    return 0;
}
