#include "kvm/devices.h"
#include "kvm/smmuv3.h"
#include "kvm/ioport.h"
#include "kvm/irq.h"
#include "kvm/util.h"
#include "kvm/kvm.h"

#include <linux/err.h>
#include <assert.h>

#define CR0_ATSCHK			(1 << 4)
#define CR0_CMDQEN			(1 << 3)
#define CR0_EVTQEN			(1 << 2)
#define CR0_PRIQEN			(1 << 1)
#define CR0_SMMUEN			(1 << 0)

static u32 cr0;
static u32 irq_ctrl;
static u32 cr1;
static u32 cr2;
static u64 cmdq_base;
static u32 cmdq_prod;
static u32 cmdq_cons;
static u32 strtab_base_cfg;
static u64 strtab_base;
static u64 evtq_base;
static u64 gerror_irq_cfg0;
static u64 evtq_irq_cfg0;

#define ARM_SMMU_CMDQ_BASE		0x90
#define ARM_SMMU_CMDQ_PROD		0x98
#define ARM_SMMU_CMDQ_CONS		0x9c

#define ARM_SMMU_EVTQ_BASE		0xa0
#define ARM_SMMU_EVTQ_PROD		0xa8
#define ARM_SMMU_EVTQ_CONS		0xac

#define ARM_SMMU_EVTQ_IRQ_CFG0		0xb0

#define CMD_OPCODE(val) (val & 0xff)

struct arm_smmu_cmd {
	union {
		u8 data8[16];
		u64 data64[2];
	};
};

enum arm_smmu_cmdq_opcode {
	CMDQ_OP_PREFETCH_CFG = 0x1,
	CMDQ_OP_CFGI_STE = 0x3,
	CMDQ_OP_CFGI_ALL = 0x4,
	CMDQ_OP_CFGI_CD = 0x5,
	CMDQ_OP_CFGI_CD_ALL = 0x6,
	CMDQ_OP_TLBI_NH_ALL = 0x10,
	CMDQ_OP_TLBI_NH_ASID = 0x11,
	CMDQ_OP_TLBI_NH_VA = 0x12,
	CMDQ_OP_TLBI_NH_VAA = 0x13,
	CMDQ_OP_TLBI_EL2_ALL = 0x20,
	CMDQ_OP_TLBI_EL2_ASID = 0x21,
	CMDQ_OP_TLBI_EL2_VA = 0x22,
	CMDQ_OP_TLBI_S12_VMALL = 0x28,
	CMDQ_OP_TLBI_S2_IPA = 0x2a,
	CMDQ_OP_TLBI_NSNH_ALL = 0x30,
	CMDQ_OP_ATC_INV = 0x40,
	CMDQ_OP_PRI_RESP = 0x41,
	CMDQ_OP_RESUME = 0x44,
	CMDQ_OP_CMD_SYNC = 0x46,
};

static void smmuv3_handle_op_prefetch_cfg(struct arm_smmu_cmd *arm_smmu_cmd)
{
	u64 ssid = (arm_smmu_cmd->data64[0] & 0xffffffff) >> 12; // lazy me
	u64 sid = arm_smmu_cmd->data64[0] >> 32;
	u64 ssv = (arm_smmu_cmd->data64[0] >> 12) & 1;

	printf("%s ssid=0x%llx sid=0x%llx ssv=%lld\n",
		__func__, ssid, sid, ssv);
}

static void smmuv3_handle_op_cfgi_ste(struct arm_smmu_cmd *arm_smmu_cmd)
{
	u64 sid = arm_smmu_cmd->data64[0] >> 32;
	u64 leaf = arm_smmu_cmd->data64[1] & 1;

	printf("%s sid=0x%llx leaf=%lld\n",
		__func__, sid, leaf);
}

static void smmuv3_handle_op_cfgi_cd(struct arm_smmu_cmd *arm_smmu_cmd)
{
	u64 ssid = (arm_smmu_cmd->data64[0] & 0xffffffff) >> 12; // lazy me
	u64 sid = arm_smmu_cmd->data64[0] >> 32;
	u64 leaf = arm_smmu_cmd->data64[1] & 1;

	printf("%s ssid=0x%llx sid=0x%llx leaf=%lld\n",
		__func__, ssid, sid, leaf);
}

static void smmuv3_handle_op_cfgi_all(struct arm_smmu_cmd *arm_smmu_cmd)
{
	u64 stream_id = arm_smmu_cmd->data64[0] >> 32;
	u64 range = arm_smmu_cmd->data64[1] & 0x1F;
	u64 start = stream_id & ~((2 >> range) - 1);
	u64 end = start + (2 << range) - 1;

	printf("%s stream id=0x%llx range=0x%llx start=0x%llx end=0x%llx\n", __func__,
			stream_id, range, start, end);
}

static void smmuv3_handle_op_tlbi_nsnh_all(struct arm_smmu_cmd *arm_smmu_cmd)
{
	printf("%s\n", __func__);
}

static void smmuv3_handle_cmdq_prod(struct kvm *kvm)
{
	u64 base = cmdq_base;
	u64 log = cmdq_base & 0x1F;
	u64 entries = 1 << log;

	base >>= 5;
	base <<= 8 + 5;
	base >>= 8;

//	printf("%s1 base=0x%llx cmdq_base=0x%llx cmdq_prod=0x%x cmdq_cons=0x%x\n",
//		__func__, base, cmdq_base, cmdq_prod, cmdq_cons);

	struct arm_smmu_cmd *arm_smmu_cmd = (struct arm_smmu_cmd *)guest_flat_to_host(kvm, base);
	u32 index;
	for (index = cmdq_cons, arm_smmu_cmd += index; index < cmdq_prod; index++, arm_smmu_cmd++) {
		
		switch (arm_smmu_cmd->data8[0])
		{
		case CMDQ_OP_PREFETCH_CFG:
			smmuv3_handle_op_prefetch_cfg(arm_smmu_cmd);
			break;
		case CMDQ_OP_CFGI_STE:
			smmuv3_handle_op_cfgi_ste(arm_smmu_cmd);
			break;
		case CMDQ_OP_CFGI_CD:
			smmuv3_handle_op_cfgi_cd(arm_smmu_cmd);
			break;
		case CMDQ_OP_CFGI_ALL:
			smmuv3_handle_op_cfgi_all(arm_smmu_cmd);
			break;
		case CMDQ_OP_TLBI_NSNH_ALL:
			smmuv3_handle_op_tlbi_nsnh_all(arm_smmu_cmd);
			break;
		case CMDQ_OP_CMD_SYNC:
			break;
		default:
			printf("%s1 index=0x%x unhandled opcode=0x%x\n", __func__, 
							index, arm_smmu_cmd->data8[0]);
			break;
		}
		if (index == entries) {
			printf("%s2 index=0x%x entries=0x%llx wrapping cmdq_cons=0x%x cmdq_prod=0x%x\n", __func__, 
							index, entries, cmdq_cons, cmdq_prod);
			index = 0;
		}
	}
	cmdq_cons = cmdq_prod;
}

static void smmuv3_mmio_access_32b(struct kvm *kvm, u64 addr, u8 *data, u8 is_write)
{
	if (is_write) {
		u32 value;

		switch (addr) {
		case 0x20: // CR0
			memcpy(&cr0, data, 4);
			break;
		case 0x28: // CR1
			memcpy(&cr1, data, 4);
			break;
		case 0x2c: // CR2
			memcpy(&cr2, data, 4);
			break;
		case 0x50:  // IRQ_CTRL
			memcpy(&irq_ctrl, data, 4);
			break;
		case 0x88:  // STRTAB_BASE_CFG
			memcpy(&strtab_base_cfg, data, 4);
			break;
		case 0x98:  // CMDQ_PROD
			memcpy(&cmdq_prod, data, 4);
			smmuv3_handle_cmdq_prod(kvm);
			break;
		case 0x9c:  // CMDQ_CONS
			memcpy(&cmdq_cons, data, 4);
			break;
		default:
			memcpy(&value, data, 4);
			printf("%s2 addr=0x%llx value=0x%x is_write=%d\n",
				__func__, addr, value, is_write);
		}
	} else {
		u32 value;

		switch (addr) {
		case 0x0: // IDR0
			value = 0xd44141a;
			break;
		case 0x4: // IDR1
			value = 0x82730510;
			break;
		case 0x8: // IDR2
			value = 0x0;
			break;
		case 0xc: // IDR3
			value = 0x1404;
			break;
		case 0x14: // IDR5
			value = 0x75;
			break;
		case 0x18: // IIDR
			value = 0x0;
			break;
		case 0x20: // CR0
			value = cr0;
			break;
		case 0x24: // CR0ACK
			value = cr0;
			break;
		case 0x54: // IRQ_CTRLACK
			value = irq_ctrl;
			break;
		case 0x98:  // CMDQ_PROD
			value = cmdq_prod;
			break;
		case 0x9c:  // CMDQ_CONS
			value = cmdq_cons;
			break;
		default:
			printf("%s3 addr=0x%llx data=%p is_write=%d\n",
				__func__, addr, data, is_write);
			value = 0xff000000 + addr;
		}
		memcpy(data, &value, 4);
	}
}

static void smmuv3_mmio_access_64b(struct kvm *kvm, u64 addr, u8 *data, u8 is_write)
{
	if (is_write) {
		u64 value;
		switch (addr) {
		case 0x68: // GERROR_IRQ_CFG0
			memcpy(&gerror_irq_cfg0, data, 8);
			break;
		case 0x80: // STRTAB_BASE
			memcpy(&strtab_base, data, 8);
			break;
		case 0x90: // CMDQ_BASE
			memcpy(&cmdq_base, data, 8);
			break;
		case 0xa0: // EVTQ_BASE
			memcpy(&evtq_base, data, 8);
			break;
		case 0xb0: // EVTQ_IRQ_CFG0
			memcpy(&evtq_irq_cfg0, data, 8);
			break;
		default:
			memcpy(&value, data, 8);
			printf("%s2 addr=0x%llx value=0x%llx is_write=%d\n",
				__func__, addr, value, is_write);
		}
	} else {
		u64 value;

		switch (addr) {
		default:
			printf("%s3 addr=0x%llx data=%p is_write=%d\n",
				__func__, addr, data, is_write);
			value = 0xff000000 + addr;
		}
		memcpy(data, &value, 8);
	}
}

static void smmuv3_mmio_access(struct kvm_cpu *vcpu, u64 addr, u8 *data,
				   u32 len, u8 is_write, void *kvm)
{
	addr -= SMMUV3_AREA;

	if (len == 4) {
		smmuv3_mmio_access_32b(kvm, addr, data, is_write);
		return;
	} else if (len == 8) {
		smmuv3_mmio_access_64b(kvm, addr, data, is_write);
		return;
	}

	printf("%s3 addr=0x%llx data=%p len=0x%x is_write=%d\n",
				__func__, addr, data, len, is_write);
}

int smmuv3__init(struct kvm *kvm)
{
	int r;

	printf("%s SMMUV3_AREA=0x%llx\n", __func__, SMMUV3_AREA);

	r = kvm__register_mmio(kvm, SMMUV3_AREA, PCI_CFG_SIZE, false,
			       smmuv3_mmio_access, kvm);

	return r;
}
dev_base_init(smmuv3__init);

int smmuv3__exit(struct kvm *kvm)
{
	return 0;
}
dev_base_exit(smmuv3__exit);
