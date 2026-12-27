// KernelGuard eBPF outbound network connection-attempt monitor (BCC).
// Attaches to tracepoint syscalls:sys_enter_connect and sends events
// to userspace via a BCC perf buffer.
//
// Note: sys_enter_connect observes a connect() syscall *attempt*. It does not
// prove the connection succeeded, nor does it directly expose socket protocol
// (TCP vs UDP) in the tracepoint arguments.

#include <uapi/linux/in.h>
#include <uapi/linux/in6.h>
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/socket.h>

#define TASK_COMM_LEN 16

struct connect_event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 tgid;
    u32 uid;
    u32 gid;
    u16 family;
    u16 port;
    u8 protocol;   /* 0 = unknown, 6 = TCP (IPPROTO_TCP), 17 = UDP (IPPROTO_UDP) */
    u8 reserved[3];
    u8 daddr_v4[4];
    u8 daddr_v6[16];
    char comm[TASK_COMM_LEN];
};

BPF_PERF_OUTPUT(connect_events);

TRACEPOINT_PROBE(syscalls, sys_enter_connect)
{
    struct connect_event_t event = {};
    struct sockaddr *uaddr = (struct sockaddr *)args->uservaddr;
    int addrlen = args->addrlen;
    u16 family = 0;

    if (!uaddr || addrlen < (int)sizeof(u16)) {
        return 0;
    }

    if (bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family) != 0) {
        return 0;
    }

    if (family != AF_INET && family != AF_INET6) {
        return 0;
    }

    event.family = family;
    event.protocol = 0; /* Protocol cannot be safely inferred from tracepoint args alone */

    if (family == AF_INET) {
        struct sockaddr_in sin = {};
        if (addrlen < (int)sizeof(struct sockaddr_in)) {
            return 0;
        }
        if (bpf_probe_read_user(&sin, sizeof(sin), uaddr) != 0) {
            return 0;
        }
        event.port = bpf_ntohs(sin.sin_port);
        __builtin_memcpy(event.daddr_v4, &sin.sin_addr.s_addr, 4);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        if (addrlen < (int)sizeof(struct sockaddr_in6)) {
            return 0;
        }
        if (bpf_probe_read_user(&sin6, sizeof(sin6), uaddr) != 0) {
            return 0;
        }
        event.port = bpf_ntohs(sin6.sin6_port);
        __builtin_memcpy(event.daddr_v6, &sin6.sin6_addr.in6_u.u6_addr8, 16);
    }

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = (u32)pid_tgid;
    event.tgid = (u32)(pid_tgid >> 32);
    event.uid = (u32)uid_gid;
    event.gid = (u32)(uid_gid >> 32);
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    connect_events.perf_submit(args, &event, sizeof(event));
    return 0;
}
