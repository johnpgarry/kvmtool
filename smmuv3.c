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


static void smmuv3_mmio_access_32b(u64 addr, u8 *data, u8 is_write)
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

static void smmuv3_mmio_access_64b(u64 addr, u8 *data, u8 is_write)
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
		smmuv3_mmio_access_32b(addr, data, is_write);
		return;
	} else if (len == 8) {
		smmuv3_mmio_access_64b(addr, data, is_write);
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
