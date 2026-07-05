# Top-level orchestration for the eBPF-kfunc demo.
#
#   make module   # build the kernel module (+ its BTF)
#   make load     # insmod the module
#   make gadget   # build the Inspektor Gadget image
#   make run      # run the gadget (module must be loaded)
#   make unload   # rmmod the module
#   make clean    # remove build artifacts

IMAGE      ?= hello-kfunc:latest
IG         ?= ig
MODULE_DIR := module
GADGET_DIR := gadget
KO         := $(MODULE_DIR)/hello_kfunc.ko

.PHONY: all module gadget load unload run clean help

all: module gadget ## build the module and the gadget image

module: ## build the kernel module and attach its BTF
	$(MAKE) -C $(MODULE_DIR)

gadget: ## build the Inspektor Gadget image
	sudo $(IG) image build -t $(IMAGE) $(GADGET_DIR)

load: module ## insert the kernel module (registers the kfuncs)
	sudo insmod $(KO)

unload: ## remove the kernel module
	sudo rmmod hello_kfunc

# --verify-image=false / --pull never because the image is locally built and unsigned.
run: ## run the gadget; trigger events by exec'ing anything in another shell
	sudo $(IG) run $(IMAGE) --verify-image=false --pull never

clean: ## clean the kernel module build artifacts
	$(MAKE) -C $(MODULE_DIR) clean

help: ## show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-8s\033[0m %s\n", $$1, $$2}'
