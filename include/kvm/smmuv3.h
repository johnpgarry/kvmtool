#ifndef KVM__SMMUV3_H
#define KVM__SMMUV3_H

#include <linux/types.h>
#include <linux/kvm.h>
#include <linux/pci_regs.h>
#include <linux/virtio_pci.h>
#include <endian.h>
#include <stdbool.h>

#include "kvm/devices.h"
#include "kvm/msi.h"
#include "kvm/fdt.h"
#include "kvm/kvm-arch.h"

#define SMMUV3_AREA	(KVM_MMIO_START + 0x3000000)
#define SMMUV3_SIZE (128 * 1024)


int smmuv3__init(struct kvm *kvm);
int smmuv3__exit(struct kvm *kvm);

#endif /* KVM__SMMUV3_H */
