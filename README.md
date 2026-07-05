# eBPF kfuncs from a kernel module + Inspektor Gadget

A minimal, end-to-end demo showing how to:

1. Define **custom eBPF kfuncs** in an out-of-tree **kernel module**, and
2. Call them from an eBPF program packaged as an **Inspektor Gadget** gadget.

## What is a kfunc?

A **kfunc** ("BPF kernel function") is a kernel function that eBPF programs are
allowed to call directly. Unlike BPF *helpers* — a fixed, numbered ABI compiled
into the kernel — kfuncs are discovered by **name through BTF**. That means an
out-of-tree kernel module can register brand-new callable functions for eBPF at
runtime, with **no changes to the core kernel**.

This demo exports one trivial kfunc from a module:

| kfunc                              | effect                                   |
| ---------------------------------- | ---------------------------------------- |
| `bpf_hello_world(dst, dst__sz)`    | writes `"Hello, world!"` into `dst`      |

and a gadget that, on every `execve(2)`, calls it and reports the string.

## Prerequisites

- A kernel with `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_DEBUG_INFO_BTF_MODULES=y` and
  module support. Loading an unsigned module requires Secure Boot to be **off**
  (or the module to be signed) — check with `mokutil --sb-state`.
- Kernel build headers: `/lib/modules/$(uname -r)/build`, and a `gcc` matching
  the one the kernel was built with.
- `make`, `pahole` (>= 1.24; Debian/Ubuntu package `dwarves`), and
  `resolve_btfids`. The latter usually ships prebuilt under
  `.../build/tools/bpf/resolve_btfids/`; if your headers package doesn't include
  it, `module/gen-btf.sh` tries to build it, or build it once yourself:
  `make -C /lib/modules/$(uname -r)/build/tools/bpf/resolve_btfids`.
- [`ig`](https://github.com/inspektor-gadget/inspektor-gadget) (the Inspektor
  Gadget CLI) and a container runtime (`docker`) for `ig image build`.

> Tested on: Ubuntu 24.04, kernel 6.17, `ig` v0.53.2, pahole v1.25, clang 18.
> The BTF handling adapts automatically to your kernel headers (see below), so
> the same steps work whether or not your build tree ships a `vmlinux`.

## Build & run

```console
# 1. Build the module (+ its BTF) and load it
$ make load

# 2. Build the gadget image
$ make gadget

# 3. Run the gadget (leave it running)
$ make run
```

Then, in another terminal, run anything to generate `execve` events:

```console
$ ls ; id ; uname -a
```

You should see one `Hello, world!` per `execve`:

```
HELLO
Hello, world!
Hello, world!
Hello, world!
```

The string is written by the kernel module's kfunc, called from the gadget's
eBPF program.

## Handling the module not being loaded

The gadget doesn't hard-fail when `hello_kfunc.ko` is absent. The kfunc is
declared `__weak` and guarded with `bpf_ksym_exists()`, so if the module isn't
loaded the call is skipped and the gadget reports `no kfunc` instead:

```console
$ make unload   # stop any running gadget first (a live gadget pins the module)
$ make run
HELLO
no kfunc
no kfunc
```

Load the module and re-run, and the rows are `Hello, world!` again (the check is
resolved at load time, so re-run the gadget after `insmod`).

> Presence is detected via a weak `void` ksym (`hello_kfunc_loaded`, a symbol the
> module exports) resolved through kallsyms. Using `bpf_ksym_exists()` directly on
> the kfunc trips a bug in the loader (cilium/ebpf v0.21.0) when the kfunc is
> present, so we key off a var ksym instead.

## Cleanup

```console
$ make unload   # rmmod
$ make clean    # remove module build artifacts
```
