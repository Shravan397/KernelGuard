#include <uapi/linux/ptrace.h>

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 256

struct exec_event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 tgid;
    u32 uid;
    u32 gid;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};

BPF_PERF_OUTPUT(exec_events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    struct exec_event_t event = {};

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid = bpf_get_current_uid_gid();

    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = (u32)pid_tgid;
    event.tgid = (u32)(pid_tgid >> 32);
    event.uid = (u32)uid_gid;
    event.gid = (u32)(uid_gid >> 32);

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    if (args->filename) {
        bpf_probe_read_user_str(
            &event.filename,
            sizeof(event.filename),
            args->filename
        );
    }

    exec_events.perf_submit(args, &event, sizeof(event));

    return 0;
}
