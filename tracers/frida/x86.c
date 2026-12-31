#include <capstone.h>
#include <glib.h>
#include <gum/gumstalker.h>
#include <string.h>


/* architecture specific part of the tracer, followed by common.c (see tracer.py) */

#define TRACE_REGISTERS \
    "reg eip 4\n" \
    "reg eax 4\n" \
    "reg ebx 4\n" \
    "reg ecx 4\n" \
    "reg edx 4\n" \
    "reg ebp 4\n" \
    "reg esp 4\n" \
    "reg esi 4\n" \
    "reg edi 4\n"

/* the PC is emitted with the size of the header, the low bytes of the 64-bit value */
#define PC_SIZE                 4

#define CTX_INSN_MEMS_MAX       2


struct ctx_insn_mem {
    x86_op_mem      op;             /* operand */
    cs_ac_type      ac;             /* access type */
    gsize           size;           /* access size */
    const guint8    *ptr;           /* resolved pointer */
    gboolean         stackreg;      /* stack register for push/pop */
};

/* register indices in the trace header, the first one is the PC */
enum trace_reg {
    REG_NONE = -1,
    REG_PC,
    REG_EAX,
    REG_EBX,
    REG_ECX,
    REG_EDX,
    REG_EBP,
    REG_ESP,
    REG_ESI,
    REG_EDI,
    REG_COUNT,
};


static gint reg_index(x86_reg reg) {
    switch (reg) {
        case X86_REG_AL:
        case X86_REG_AH:
        case X86_REG_AX:
        case X86_REG_EAX:
            return REG_EAX;
        case X86_REG_BL:
        case X86_REG_BH:
        case X86_REG_BX:
        case X86_REG_EBX:
            return REG_EBX;
        case X86_REG_CL:
        case X86_REG_CH:
        case X86_REG_CX:
        case X86_REG_ECX:
            return REG_ECX;
        case X86_REG_DL:
        case X86_REG_DH:
        case X86_REG_DX:
        case X86_REG_EDX:
            return REG_EDX;
        case X86_REG_SP:
        case X86_REG_ESP:
            return REG_ESP;
        case X86_REG_BP:
        case X86_REG_EBP:
            return REG_EBP;
        case X86_REG_SI:
        case X86_REG_ESI:
            return REG_ESI;
        case X86_REG_DI:
        case X86_REG_EDI:
            return REG_EDI;
        default:
            return REG_NONE;
    }
}

static guint64 ctx_reg_read(const GumCpuContext *ctx, enum trace_reg reg) {
    switch (reg) {
        case REG_PC:
            return ctx->eip;
        case REG_EAX:
            return ctx->eax;
        case REG_EBX:
            return ctx->ebx;
        case REG_ECX:
            return ctx->ecx;
        case REG_EDX:
            return ctx->edx;
        case REG_EBP:
            return ctx->ebp;
        case REG_ESP:
            return ctx->esp;
        case REG_ESI:
            return ctx->esi;
        case REG_EDI:
            return ctx->edi;
        default:
            return 0;
    }
}

static gsize ctx_reg_bytes(const GumCpuContext *ctx, enum trace_reg reg, guint8 *value) {
    guint32 gpr = ctx_reg_read(ctx, reg);

    memcpy(value, &gpr, sizeof(gpr));
    return sizeof(gpr);
}

static const guint8 * mem_address(const GumCpuContext *cpu_ctx, const struct ctx_insn_mem *mem) {
    const x86_op_mem *mem_op = &mem->op;
    /* 32-bit address arithmetic: wraps around like the CPU does */
    guint32 addr = 0;

    if (mem->stackreg) {
        addr += ctx_reg_read(cpu_ctx, REG_ESP);
        if (mem->ac & CS_AC_WRITE) {
            addr -= mem->size;
        }
    } else {
        if (mem_op->base != X86_REG_INVALID) {
            addr += ctx_reg_read(cpu_ctx, reg_index(mem_op->base));
        }
        if (mem_op->index != X86_REG_INVALID) {
            addr += mem_op->scale * ctx_reg_read(cpu_ctx, reg_index(mem_op->index));
        }
        addr += mem_op->disp;
    }

    return (const guint8 *)(gsize)addr;
}

/* memory accesses of an instruction, their address is resolved at run time by `mem_address` */
static gsize decode_mems(const cs_insn *insn, struct ctx_insn_mem *mems) {
    const cs_x86 *insn_x86 = &(insn->detail->x86);
    gsize n_mems = 0;
    gsize i;

    if ((insn->id == X86_INS_PUSH) || (insn->id == X86_INS_POP)) {
        const cs_x86_op *op = &insn_x86->operands[0];

        /* TODO: push immediate, push/pop memory */
        if (op->type == X86_OP_REG) {
            if (op->access & CS_AC_READ) {
                mems[n_mems].ac = CS_AC_WRITE;
            } else {
                mems[n_mems].ac = CS_AC_READ;
            }
            mems[n_mems].size = op->size;
            mems[n_mems].stackreg = 1;
            ++n_mems;
        }
    }

    for (i = 0; i < insn_x86->op_count && n_mems < CTX_INSN_MEMS_MAX; ++i) {
        const cs_x86_op *op = &insn_x86->operands[i];

        switch (op->type) {
        case X86_OP_MEM:
            if (insn->id == X86_INS_LEA)
                    break;
            /* ignore the n-bytes nop */
            if (insn->id == X86_INS_NOP)
                    break;
            /* TODO: x86 segments (fs: on Windows, gs: on Linux) */
            if (op->mem.segment != X86_REG_INVALID)
                    break;
            mems[n_mems].op = op->mem;
            mems[n_mems].ac = op->access;
            mems[n_mems].size = op->size;
            mems[n_mems].stackreg = 0;
            ++n_mems;

            break;
        default:
            break;
        }
    }

    return n_mems;
}
