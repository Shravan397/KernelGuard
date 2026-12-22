
# KernelGuard Project Status

**Project:** KernelGuard — eBPF-Powered Runtime Security Sandbox
**Package version:** 0.1.0
**Development branch:** `shravan-work`
**Stable branch:** `main`

## 1. Purpose

KernelGuard is a Linux-focused project intended to monitor selected activities
of untrusted Python workloads and apply security restrictions through supported
Linux kernel mechanisms.

The project combines a Python control layer, security policy models, structured
event representations, and a planned C/eBPF monitoring layer.

This document records implemented functionality separately from planned
functionality. A policy definition or successful environment check must not be
treated as proof of runtime enforcement.

## 2. Implemented Python components

### 2.1 Package foundation

- Python package metadata is defined in `pyproject.toml`.
- The package is named `kernelguard`.
- The current package version is `0.1.0`.
- Python 3.11 or newer is required.
- The project exposes a `kernelguard` console command.
- Runtime dependencies are currently empty.
- Pytest and Ruff are configured as development dependencies.

### 2.2 Command-line interface

Location: `src/kernelguard/cli.py`

Implemented commands:

| Command | Behaviour |
|---|---|
| `kernelguard --version` | Displays the package version |
| `kernelguard status` | Displays package, platform and implementation status |
| `kernelguard doctor` | Runs Linux kernel capability diagnostics |
| `kernelguard` | Displays command help |

The current CLI does not launch or supervise an untrusted workload.

### 2.3 Linux capability diagnostics

Location: `src/kernelguard/diagnostics.py`

The diagnostics module performs read-only checks for:

- Linux platform availability.
- Kernel BTF information.
- BPF filesystem mounting.
- Tracepoint directory accessibility.
- cgroup v2 mounting and exposed controllers.
- The unprivileged BPF loading setting.

Each check reports one of three states:

- `AVAILABLE`
- `UNAVAILABLE`
- `UNKNOWN`

The diagnostic summary is intended to describe observed system capabilities.
It does not load an eBPF program, attach a hook, or prove that enforcement works.

### 2.4 Security policy models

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
- `SandboxPolicy` as the container for policy metadata and rule collections.

The policy data classes are immutable and use tuples for rule collections.

These models represent policy configuration. They do not independently restrict
operating-system activity.

### 2.5 Policy validation

Location: `src/kernelguard/policy/validator.py`

The validator checks:

- The policy object type.
- Non-empty policy names.
- Supported policy version.
- Supported policy actions.
- Network CIDR syntax.
- Network port range.
- Supported network protocol.
- Absolute filesystem paths.
- Filesystem path traversal and null-byte restrictions.
- Absolute executable paths.
- Process executable path traversal and null-byte restrictions.
- Rule collection types.

Invalid policy data raises `PolicyValidationError`.

### 2.6 JSON policy loading

Location: `src/kernelguard/policy/loader.py`

The JSON loader:

- Reads policy files using UTF-8.
- Parses JSON into Python objects.
- Rejects duplicate JSON object keys.
- Requires the expected object and field types.
- Rejects missing required fields.
- Rejects unknown fields.
- Parses process, network and filesystem rules.
- Applies defaults for optional policy fields.
- Converts rule lists into tuples.
- Runs the policy validator before returning a policy.

Loading failures are reported through `PolicyLoadError`.

The loader supports all three policy rule categories. This does not mean that
all three categories are currently evaluated by the policy engine.

### 2.7 Process policy decision engine

Location: `src/kernelguard/policy/engine.py`

The current decision engine supports `PROCESS_EXEC` events.

Its behaviour is:

1. Validate the supplied policy.
2. Confirm that the event is a process execution event.
3. Inspect process rules in their declared order.
4. Match the event target against the executable path.
5. Return the action from the first exact match.
6. Use the policy default action when no rule matches.

The result is represented by the immutable `PolicyDecision` model.

Network and filesystem event evaluation are not implemented. Unsupported event
types raise `NotImplementedError`.

The engine evaluates policy only. It does not block process execution.

### 2.8 Security event models

Location: `src/kernelguard/events/models.py`

The event model defines these event types:

- `PROCESS_EXEC`
- `NETWORK_CONNECT`
- `FILE_WRITE`

It also represents event sources and dispositions.

A `KernelEvent` includes:

- Event type.
- Timezone-aware timestamp.
- Process and thread identifiers.
- User and group identifiers.
- Command name.
- Target resource.
- Event source.
- Event disposition.
- Optional return code.
- Unique event identifier.

The model validates event data when an event is constructed.

Defining an event type does not mean that a live kernel event producer is
already connected to the application.

### 2.9 Event serialization

Location: `src/kernelguard/events/serializer.py`

The event serializer converts a validated `KernelEvent` into a JSON-compatible
dictionary or JSON string.

It converts UUIDs, timestamps and enumerated values into string
representations and supports optional JSON indentation.

This module provides serialization functionality; it does not collect events.

## 3. Environment verification

The development environment has previously been inspected under Ubuntu 24.04.5
running through WSL2.

The recorded environment checks include:

- Clang/LLVM BPF compilation target availability.
- Kernel BTF availability.
- CO-RE header generation.
- Minimal eBPF object compilation.
- Basic libbpf object loading.
- Attachment to the `syscalls:sys_enter_execve` tracepoint.
- Detachment and cleanup of the temporary BPF link.

The tracepoint program used during the basic attachment check was a no-op.
It did not transport events to Python or enforce a policy.

These checks are environment experiments, not an integrated monitoring feature.

## 4. Not yet implemented or integrated

The following capabilities remain outstanding:

- A production eBPF object build and packaging workflow.
- A Python-to-kernel event transport pipeline.
- Live process execution event collection.
- Live network connection event collection.
- Live filesystem write event collection.
- Event decoding from a kernel transport mechanism.
- Workload process creation and supervision.
- Workload cgroup creation and lifecycle management.
- Network policy decision evaluation.
- Filesystem policy decision evaluation.
- Kernel-backed network enforcement.
- Kernel-backed filesystem enforcement.
- End-to-end integration of monitoring, policy and enforcement.
- A CLI command to run an untrusted workload.
- Integrated allowed-versus-denied security tests.

## 5. Platform limitations

The previously inspected WSL2 environment reported limitations involving
BPF LSM availability, cgroup controller exposure, and BCC kernel-header
availability.

These observations apply to the inspected environment and must not be
generalized to every Linux distribution or kernel.

Capability checks must be repeated on the target host before relying on a
specific attachment or enforcement mechanism.

## 6. Development priorities

Suggested implementation order:

1. Establish a reliable eBPF build and loading workflow.
2. Implement process event collection and event transport.
3. Connect collected events to the Python event models.
4. Verify workload identity and process lifecycle handling.
5. Implement network event collection and policy evaluation.
6. Implement filesystem event collection and policy evaluation.
7. Select and test supported enforcement mechanisms.
8. Integrate the CLI, controller and event pipeline.
9. Add end-to-end security tests.
10. Document compatibility and measured behaviour.

## 7. Reporting rules

Project reports must distinguish:

- A data model from a live data source.
- A policy definition from a policy decision.
- A policy decision from kernel enforcement.
- A successful compilation from successful attachment.
- Successful attachment from event delivery.
- Event observation from an operation being blocked.

Only verified behaviour should be described as implemented.
