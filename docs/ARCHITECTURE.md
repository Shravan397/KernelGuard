
# KernelGuard Architecture

## 1. Overview

KernelGuard is being developed as a Linux-focused runtime security sandbox for
untrusted Python workloads.

The intended architecture separates policy configuration, policy evaluation,
kernel event observation, workload management and enforcement.

The current repository contains the Python foundation for several of these
responsibilities. The complete runtime pipeline is not yet integrated.

## 2. Current source layout

```text
src/
└── kernelguard/
    ├── __init__.py
    ├── cli.py
    ├── diagnostics.py
    ├── events/
    │   ├── __init__.py
    │   ├── models.py
    │   └── serializer.py
    └── policy/
        ├── __init__.py
        ├── engine.py
        ├── loader.py
        ├── models.py
        └── validator.py
```

This tree represents the current Python package structure, not the complete
planned runtime architecture.

## 3. Implemented component responsibilities

### 3.1 CLI

The CLI is the user-facing entry point.

Current responsibilities:

- Parse command-line arguments.
- Display package version.
- Display basic project status.
- Run read-only kernel diagnostics.

The CLI currently does not start an isolated workload.

### 3.2 Diagnostics

The diagnostics module checks selected Linux and kernel capabilities.

It reports availability information for BTF, bpffs, tracepoints, cgroup v2
and the unprivileged BPF setting.

The diagnostics module is deliberately read-only. It does not install kernel
programs or change host configuration.

### 3.3 Policy models

The policy models describe the configuration accepted by the Python policy
layer.

The main policy object contains:

- Policy name and version.
- Default action.
- Process rules.
- Network rules.
- Filesystem rules.

Rule objects are immutable data structures. They express intended decisions,
not kernel restrictions.

### 3.4 Policy validation

The validator checks policy structure and values before the policy is used.

It validates rule-specific fields, supported enum values, network CIDRs,
ports, absolute paths and supported policy versions.

The JSON loader calls the validator before returning a policy object.

### 3.5 Policy loader

The loader converts a JSON policy file into a `SandboxPolicy`.

Its stages are:

1. Open the requested file.
2. Decode JSON.
3. Reject duplicate object keys.
4. Check required and optional fields.
5. Parse rule objects.
6. Construct immutable policy objects.
7. Validate the completed policy.
8. Return the validated policy or raise `PolicyLoadError`.

### 3.6 Policy engine

The current engine evaluates process execution events.

It compares the event target with configured executable paths. Rules are checked
in declaration order, and the first exact match determines the action.

When no process rule matches, the policy default action is returned.

The engine currently does not evaluate network or filesystem events.
It also does not perform operating-system enforcement.

### 3.7 Event models and serialization

The event model provides a common representation for process, network and
filesystem event categories.

The serializer converts event data into JSON-compatible values.

At present, these modules define and serialize event data. They are not
connected to a live eBPF event transport pipeline.

## 4. Current policy data flow

```text
JSON policy file
      |
      v
  Policy loader
      |
      v
  Field parsing
      |
      v
 Policy validator
      |
      v
 SandboxPolicy
      |
      v
 Process policy engine
      |
      v
  PolicyDecision
```

The current engine accepts a `KernelEvent` supplied by the caller.
The application does not yet obtain that event from an integrated kernel
monitoring pipeline.

## 5. Current event data flow

The implemented event representation supports this conceptual flow:

```text
KernelEvent instance
      |
      v
 Event validation
      |
      v
 Event serializer
      |
      v
 JSON-compatible dictionary
      |
      v
     JSON
```

A live event producer, transport mechanism and event consumer still need to
be implemented and integrated.

## 6. Intended runtime architecture

The intended end-to-end design is:

```text
User command and policy
          |
          v
      Python CLI
          |
          v
   Runtime controller
          |
          +--------------------+
          |                    |
          v                    v
   Policy loader         Capability checks
          |                    |
          v                    |
   Policy validator            |
          |                    |
          v                    |
   Policy evaluation           |
          |                    |
          +---------+----------+
                    |
                    v
             Workload manager
                    |
                    v
          Untrusted child process
                    |
                    v
          Kernel event observation
                    |
                    v
             Event transport
                    |
                    v
             Event processing
                    |
                    v
           Policy decision
                    |
                    v
       Supported enforcement layer
```

This diagram describes the target design. It is not a representation of a
fully implemented runtime.

## 7. Monitoring and enforcement boundaries

Monitoring and enforcement are separate responsibilities.

### Monitoring

Monitoring reports selected activity from the operating system.

Potential event categories include:

- Process execution.
- Outbound TCP connections.
- Filesystem write-related activity.

The exact event coverage depends on the selected kernel hook and its semantics.

### Policy evaluation

Policy evaluation determines which configured action applies to an event.

A returned action is a software decision. It does not itself prevent the
underlying operation.

### Enforcement

Enforcement requires an appropriate kernel mechanism that can actually
allow or reject the operation.

A tracepoint used for observation must not be described as a syscall-denial
mechanism.

KernelGuard must report an operation as blocked only when an implemented and
tested enforcement mechanism has rejected it.

## 8. Planned runtime responsibilities

The future runtime controller is expected to coordinate:

- Policy loading and validation.
- Kernel capability checks.
- Workload process startup.
- Workload identity and isolation.
- eBPF object loading and attachment.
- Event transport and decoding.
- Policy evaluation.
- Enforcement integration.
- Process termination and resource cleanup.

These responsibilities are planned and should be implemented incrementally.

## 9. Error handling expectations

The runtime should distinguish between:

- Invalid policy input.
- Unsupported policy features.
- Missing kernel capabilities.
- Permission failures.
- BPF object loading failures.
- Attachment failures.
- Event transport failures.
- Policy evaluation errors.
- Enforcement failures.
- Workload startup and cleanup failures.

An unavailable security control must not silently be treated as active.

## 10. Security boundaries

The controller should perform only the privileged operations required for
runtime setup.

Untrusted Python code must not inherit controller privileges.

Workload scoping must be established before untrusted code executes.

A process identifier alone is not a complete isolation boundary.

Cleanup must account for child processes, BPF links, maps and cgroup resources
where those resources are introduced.

## 11. Testing boundaries

Python unit tests can validate policy models, validation, JSON loading,
decision logic, event models and serialization without loading eBPF programs.

Kernel integration tests are separately required to verify:

- BPF object loading.
- Hook attachment.
- Event generation.
- Event delivery.
- Workload attribution.
- Actual enforcement behaviour.
- Cleanup after normal and abnormal termination.

Passing unit tests does not prove that kernel monitoring or enforcement works.

## 12. Architecture evolution

As new components are implemented, this document should be updated to identify:

1. The source module responsible for the component.
2. Its public interface.
3. Its dependencies.
4. Its error behaviour.
5. Its test coverage.
6. Its kernel and platform requirements.
7. Whether it observes, evaluates or enforces activity.

The architecture documentation must always distinguish implemented components
from proposed components.
