// SPDX-License-Identifier: GPL-2.0
/*
 * hello_kfunc - a minimal demo of defining custom eBPF kfuncs in a module.
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>

/* kallsyms-visible flag the gadget weak-references to detect this module. */
int hello_kfunc_loaded __attribute__((used)) = 1;

__bpf_kfunc_start_defs();

/* The "__sz" suffix marks dst as a writable buffer of dst__sz bytes. */
__bpf_kfunc void bpf_hello_world(char *dst, u32 dst__sz)
{
	snprintf(dst, dst__sz, "Hello, world!");
}

__bpf_kfunc_end_defs();

/* List the kfunc's BTF ID; resolve_btfids fills it in at build time. */
BTF_KFUNCS_START(bpf_hello_kfunc_ids)
BTF_ID_FLAGS(func, bpf_hello_world)
BTF_KFUNCS_END(bpf_hello_kfunc_ids)

static const struct btf_kfunc_id_set bpf_hello_kfunc_set = {
	.owner = THIS_MODULE,
	.set   = &bpf_hello_kfunc_ids,
};

static int __init hello_kfunc_init(void)
{
	int ret;

	/* UNSPEC = "common" set: callable from any program type. */
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_UNSPEC,
					&bpf_hello_kfunc_set);
	if (ret) {
		pr_err("hello_kfunc: register_btf_kfunc_id_set failed: %d\n",
		       ret);
		return ret;
	}

	pr_info("hello_kfunc: loaded; registered kfunc bpf_hello_world()\n");
	return 0;
}

static void __exit hello_kfunc_exit(void)
{
	pr_info("hello_kfunc: unloaded\n");
}

module_init(hello_kfunc_init);
module_exit(hello_kfunc_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ebpf-kfunc demo");
MODULE_DESCRIPTION("Demo module exporting a custom eBPF kfunc (hello world)");
