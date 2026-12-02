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

static u32 enables;
static u32 irq_ctrl;

static void smmuv3_mmio_access(struct kvm_cpu *vcpu, u64 addr, u8 *data,
				   u32 len, u8 is_write, void *kvm)
{
	addr -= SMMUV3_AREA;

	if (is_write) {
		u32 value;
		memcpy(&value, data, 4);

		switch (addr) {
		case 0x20: // CR0
			memcpy(&enables, data, 4);
			break;
		case 0x50:  //IRQ_CTRL
			memcpy(&irq_ctrl, data, 4);
			break;
		default:
			printf("%s2 addr=0x%llx value=0x%x len=0x%x is_write=%d\n",
				__func__, addr, value, len, is_write);
		}
		memcpy(data, &value, 4);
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
		case 0x24: // CR0ACK
			value = enables;
			break;
		case 0x54: //IRQ_CTRLACK
			value = irq_ctrl;
			break;
		default:
			printf("%s3 addr=0x%llx data=%p len=0x%x is_write=%d\n",
				__func__, addr, data, len, is_write);
			value = 0xff000000 + addr;
		}
		memcpy(data, &value, 4);
	}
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
