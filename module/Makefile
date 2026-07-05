# Build the hello_kfunc module, then run gen-btf.sh to ensure the .ko carries
# module BTF (needed for kfunc resolution). See gen-btf.sh.

ifeq ($(KERNELRELEASE),)
# ---- normal (out-of-kbuild) invocation ------------------------------------
KDIR           ?= /lib/modules/$(shell uname -r)/build
PWD            := $(shell pwd)
VMLINUX_BTF    ?= /sys/kernel/btf/vmlinux
PAHOLE         ?= pahole
RESOLVE_BTFIDS ?= $(KDIR)/tools/bpf/resolve_btfids/resolve_btfids
MODULE         := hello_kfunc.ko

all: btf

modules:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

btf: modules
	@KDIR='$(KDIR)' VMLINUX_BTF='$(VMLINUX_BTF)' PAHOLE='$(PAHOLE)' \
		RESOLVE_BTFIDS='$(RESOLVE_BTFIDS)' \
		sh $(PWD)/gen-btf.sh $(PWD)/$(MODULE)

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

.PHONY: all modules btf clean

else
# ---- kbuild invocation ----------------------------------------------------
obj-m += hello_kfunc.o
endif
