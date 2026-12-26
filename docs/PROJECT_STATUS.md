# KernelGuard Project Status

**Project:** KernelGuard — eBPF-Powered Runtime Security Sandbox
**Package version:** 0.1.0
**Development branch:** `shravan-work`
**Stable branch:** `main`
**Status date:** 26 December 2026

## 1. Purpose

KernelGuard is a Linux-focused runtime security project designed to monitor selected activities of untrusted workloads and evaluate those activities against configurable security policies.

The project combines:

- Python control and runtime components.
- C/eBPF kernel event monitoring.
- Structured security event models.
- Policy validation and decision evaluation.
- Linux capability diagnostics.

The implementation distinguishes observation, policy evaluation, and kernel enforcement. These are separate capabilities and must be reported independently.

## 2. Implementation Summary

| Component | Status |
|---|---|
| Python package foundation | Implemented |
| CLI foundation | Implemented |
| Linux capability diagnostics | Implemented |
| Security policy models | Implemented |
| Policy validation | Implemented |
| JSON policy loading | Implemented |
| Security event models | Implemented |
| Event serialization | Implemented |
| Process execution eBPF monitor | Implemented |
| Live process event collection | Verified |
| Python event decoding | Implemented |
| Process policy decision engine | Implemented |
| Process monitoring runtime | Implemented |
| CLI monitoring integration | Implemented |
| Network event monitoring | Under development |
| Filesystem event monitoring | Not implemented |
| Network policy evaluation | Not implemented |
| Filesystem policy evaluation | Not implemented |
| Kernel-level enforcement | Not implemented |
| Complete workload isolation | Not implemented |

## 3. Implemented Python Components

### 3.1 Package foundation

Location: `pyproject.toml`

- Package name: `kernelguard`.
- Version: `0.1.0`.
- Minimum Python version: 3.11.
- Console command: `kernelguard`.
- Development tools include pytest and Ruff.

### 3.2 Command-line interface

Location: `src/kernelguard/cli.py`

Implemented commands:

| Command | Behaviour |
|---|---|
| `kernelguard --version` | Displays package version |
| `kernelguard status` | Displays implementation and platform status |
| `kernelguard doctor` | Performs Linux capability diagnostics |
| `kernelguard monitor --policy PATH` | Starts process monitoring using a policy |
| `kernelguard` | Displays command help |

The monitor command connects the process runtime to the CLI and reports structured events and policy decisions.

A complete workload launcher and supervisor are not yet implemented.

### 3.3 Linux capability diagnostics

Location: `src/kernelguard/diagnostics.py`

The diagnostics module performs read-only checks for:

- Linux platform availability.
- Kernel BTF information.
- BPF filesystem mounting.
- Tracepoint accessibility.
- cgroup v2 mounting and exposed controllers.
- Unprivileged BPF loading configuration.

Each diagnostic reports:

- `AVAILABLE`
- `UNAVAILABLE`
- `UNKNOWN`

These checks describe observed capabilities. They do not prove that a particular enforcement mechanism is operational.

### 3.4 Security policy models

Location: `src/kernelguard/policy/models.py`

The policy model defines four actions:

- `allow`
- `deny`
- `alert`
- `audit`

It also defines:

- `ProcessRule` for executable paths.
- `NetworkRule` for destination CIDRs and optional ports.
- `FilesystemRule` for filesystem paths and write operations.
- `SandboxPolicy` for policy metadata, default action, and rule collections.

The policy data classes are immutable and use tuples for rule collections.

The existence of network and filesystem models does not mean those event types are currently enforced or evaluated.

### 3.5 Policy validation

Location: `src/kernelguard/policy/validator.py`

The validator checks policy structure and supported values, including:

- Policy object type and name.
- Supported policy version.
- Policy action values.
- Network CIDR syntax and port range.
- Supported network protocol.
- Absolute filesystem paths.
- Path traversal and null-byte restrictions.
- Absolute executable paths.
- Rule collection types.

Invalid policy data raises `PolicyValidationError`.

### 3.6 JSON policy loading

Location: `src/kernelguard/policy/loader.py`

The loader:

- Reads UTF-8 policy files.
- Parses JSON into Python objects.
- Rejects duplicate JSON object keys.
- Checks required and unknown fields.
- Parses process, network, and filesystem rules.
- Applies supported defaults.
- Converts rule lists into immutable tuples.
- Validates the resulting policy.

Loading failures are reported through `PolicyLoadError`.

The loader supports the policy data model. Actual evaluation is currently implemented only for process execution events.

### 3.7 Process policy decision engine

Location: `src/kernelguard/policy/engine.py`

The decision engine supports `PROCESS_EXEC` events.

Evaluation behaviour:

1. Validate the policy.
2. Confirm that the event type is supported.
3. Inspect process rules in declaration order.
4. Compare the requested executable target against each rule.
5. Return the action from the first exact match.
6. Use the configured default action when no rule matches.

The result is represented by an immutable `PolicyDecision`.

Unsupported event types, including network and filesystem events, are not evaluated by this engine and raise `NotImplementedError`.

The engine does not block the underlying operating-system operation.

### 3.8 Security event models

Location: `src/kernelguard/events/models.py`

Defined event types:

- `PROCESS_EXEC`
- `NETWORK_CONNECT`
- `FILE_WRITE`

The model also represents event sources and dispositions.

A `KernelEvent` contains structured information such as:

- Event type.
- Timestamp.
- Process and thread identifiers.
- User and group identifiers.
- Command name.
- Target resource.
- Event source.
- Event disposition.
- Optional return code.
- Event identifier.

The model validates event data during construction.

### 3.9 Event serialization

Location: `src/kernelguard/events/serializer.py`

The serializer converts validated security events into JSON-compatible dictionaries or JSON strings.

It handles UUIDs, timestamps, enumerated values, and optional JSON indentation.

## 4. Process Execution Monitoring

### 4.1 eBPF implementation

Locations:

- `ebpf/process/exec_monitor.c`
- `src/kernelguard/monitoring/process.py`

The process monitor uses BCC to load a C/eBPF program and attach it to:

`syscalls:sys_enter_execve`

The eBPF program observes execution attempts and transfers event data through a perf event buffer.

The Python monitor receives and decodes the event data into KernelGuard event objects.

### 4.2 Runtime integration

Location: `src/kernelguard/runtime/monitor.py`

`ProcessPolicyRuntime` integrates:

- The process execution monitor.
- Kernel event reception.
- Event decoding.
- Process policy evaluation.
- Structured event and decision reporting.

The runtime currently handles process execution events.

### 4.3 CLI integration

Location: `src/kernelguard/cli.py`

The CLI monitoring command starts the process policy runtime, polls for events, and reports the resulting event and decision information.

The output explicitly identifies enforcement as not applied.

### 4.4 Real environment verification

A real monitoring test was performed in the WSL2 Ubuntu environment.

The verification included:

1. Preparing kernel headers matching the running WSL kernel.
2. Importing the BCC Python bindings.
3. Loading and attaching the process monitor.
4. Generating harmless process execution activity.
5. Receiving real kernel events in Python.
6. Decoding process identifiers and executable targets.
7. Producing structured KernelGuard event output.
8. Evaluating events against a supplied process policy.
9. Stopping the monitor and cleaning up.

The observed test workload included harmless system executables such as `/usr/bin/sleep`, `/usr/bin/true`, and `/usr/bin/id`.

The monitor successfully received real kernel events. This verifies process event observation and delivery in the tested environment.

### 4.5 Event attribution qualification

At `sys_enter_execve`, the calling task's command name may still identify the caller rather than the requested executable.

KernelGuard therefore distinguishes the command name from the requested executable target.

An event at syscall entry records an execution attempt. It does not prove that the requested executable successfully started.

## 5. Network Monitoring

Network monitoring is a separate development task.

The network event model and policy configuration structures exist, but the network monitoring implementation is not yet considered complete.

Before accepting a network monitor as implemented, verification must cover:

- Correct kernel hook attachment.
- IPv4 event handling.
- IPv6 event handling.
- Protocol classification.
- Event structure alignment between C and Python.
- Real event delivery.
- Correct distinction between connection attempts and successful connections.
- Runtime integration and tests.

A syscall-entry connection event must not automatically be described as a successful network connection.

Network policy evaluation and kernel-level network blocking remain unimplemented.

## 6. Filesystem Monitoring and Enforcement

Filesystem event capture has not yet been integrated.

Filesystem policy models exist, but filesystem event evaluation and kernel-level filesystem enforcement remain unimplemented.

Any future filesystem implementation must document the selected hook, coverage, supported kernel capabilities, and tested behaviour.

## 7. Enforcement and Workload Isolation

KernelGuard currently performs process event observation and policy evaluation.

It does not yet prevent the observed process execution operation.

The CLI reports:

`"enforcement": "not_applied"`

The following capabilities remain outstanding:

- Kernel-backed process execution blocking.
- Kernel-backed network restrictions.
- Kernel-backed filesystem restrictions.
- Complete workload cgroup management.
- Workload process placement before untrusted execution.
- A complete sandbox launcher.
- Child process supervision and cleanup.
- End-to-end allowed-versus-denied security tests.

A policy decision of `deny` is not proof that the kernel rejected an operation.

## 8. Environment and Platform Verification

The development environment uses Ubuntu 24.04.5 under WSL2.

Recorded kernel:

`5.15.167.4-microsoft-standard-WSL2`

The BCC build environment required matching kernel source and prepared headers.

The verified process monitoring test demonstrates that BCC compilation, kernel attachment, event delivery, and Python decoding work in this tested environment.

Previously observed limitations include BPF LSM availability and cgroup controller exposure. These findings apply to the inspected WSL configuration and must be checked again on other systems.

## 9. Automated Testing

The last recorded full test run following process runtime and CLI integration reported:

- 196 tests passed.
- 1 test skipped.
- Ruff checks passed.
- Git diff whitespace checks passed.

These results are historical verification records. The test suite must be rerun after subsequent changes.

Recommended verification commands:

```bash
python -m pytest -q
ruff check .
git diff --check
```

Kernel-dependent integration tests must be run on a host that supports the required BPF capabilities.

## 10. Development Priorities

1. Complete review and verification of the network monitoring contribution.
2. Integrate only verified network event behaviour.
3. Add filesystem monitoring.
4. Implement network and filesystem policy evaluation.
5. Investigate supported kernel enforcement mechanisms.
6. Implement workload scoping and lifecycle management.
7. Build a complete sandbox execution workflow.
8. Add end-to-end security tests.
9. Measure monitoring overhead.
10. Complete compatibility, installation, and delivery documentation.

## 11. Reporting Rules

All project reports must distinguish:

- A data model from a live kernel event source.
- A policy definition from a policy decision.
- A policy decision from actual kernel enforcement.
- A syscall-entry event from successful operation completion.
- A successful compilation from successful kernel attachment.
- Successful attachment from actual event delivery.
- Unit-test success from kernel integration verification.

Only behaviour supported by implementation and test evidence should be reported as complete.

---

**Current project milestone:** Real process execution monitoring with Python policy evaluation and CLI runtime integration. Network monitoring and security enforcement remain separate unfinished milestones.
