// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Inspektor Gadget gadget: on each execve, call the hello_kfunc module's
 * bpf_hello_world() kfunc and emit the "Hello, world!" string it writes.
 */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include <gadget/types.h>
#include <gadget/buffer.h>
#include <gadget/macros.h>

#define GREETING_LEN 16

/* kfunc provided by the hello_kfunc kernel module. */
extern void bpf_hello_world(char *dst, __u32 dst__sz) __ksym;

struct event {
	gadget_timestamp timestamp_raw;
	char hello[GREETING_LEN]; /* filled by bpf_hello_world() */
};

GADGET_TRACER_MAP(events, 1024 * 256);
GADGET_TRACER(exec, events, event);

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx)
{
	struct event *event;

	event = gadget_reserve_buf(&events, sizeof(*event));
	if (!event)
		return 0;

	event->timestamp_raw = bpf_ktime_get_ns();
	bpf_hello_world(event->hello, sizeof(event->hello));

	gadget_submit_buf(ctx, &events, event, sizeof(*event));
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
