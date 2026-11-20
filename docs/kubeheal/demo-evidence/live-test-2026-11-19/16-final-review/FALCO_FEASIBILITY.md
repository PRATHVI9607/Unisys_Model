# Falco feasibility on k3d-kubeheal (read-only look, nothing installed), 2026-11-20

Question: could Falco run on this cluster, which driver could work? Only read-only commands were used (`kubectl get nodes`, `docker exec ... ls / cat / zcat`, `kubectl exec ... ls`). Raw output: `10_falco_feasibility_raw.txt`, `11_falco_kernel_config.txt`. Falco is not installed (0 Falco pods or DaemonSets).

## Measured on this machine
| Item | Observed |
|---|---|
| Nodes | 3 (server-0, agent-0, agent-1), K3s v1.35.5+k3s1, containerd 2.2.3, amd64 |
| Kernel | `6.18.33.2-microsoft-standard-WSL2` on all three; it is the shared kernel of Docker Desktop's WSL2 VM (`docker info`), so there is one kernel, not three |
| BTF | `/sys/kernel/btf/vmlinux` exists (6,677,359 bytes) inside each node and inside a Security Agent pod; `CONFIG_DEBUG_INFO_BTF=y` |
| BPF | `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_BPF_EVENTS=y`, `CONFIG_BPF_LSM=y`; `unprivileged_bpf_disabled` is 2 |
| Tracing | `CONFIG_KPROBES=y`, `CONFIG_UPROBES=y`, `CONFIG_TRACEPOINTS=y`, `CONFIG_PERF_EVENTS=y`, `CONFIG_FTRACE=y`; `/sys/kernel/tracing` and `/sys/kernel/debug` present |
| Modules | `CONFIG_MODULES=y`, but no `/lib/modules` and no `/usr/src` (no kernel headers) in the nodes |
| bpffs | `/sys/fs/bpf` directory exists but is not mounted in the node (0 bpf mounts) |
| Capabilities | the node containers have the full capability set (`CapBnd 000001ffffffffff`); the current Security Agent runs unprivileged with only `SYS_PTRACE` and `DAC_READ_SEARCH` and hostPID |

## Candidate drivers (the requirements below are my recollection of the Falco documentation, not checked in this session)
1. **Modern eBPF probe (CO-RE).** The best fit. It needs a kernel of about 5.8 or newer with BTF and the BPF ring buffer, and it ships inside the Falco binary, so no headers or module build are needed. This kernel (6.18) has BTF and BPF enabled. Untested: whether the k3d node's container limits (no bpffs mount, seccomp or AppArmor profiles, `unprivileged_bpf_disabled=2`) still allow Falco to load it when run as a privileged DaemonSet.
2. **Classic eBPF probe and kernel module.** Not practical here: they need kernel headers or a prebuilt driver for exactly this WSL2 kernel, and the nodes have neither `/lib/modules` nor `/usr/src`. Falco's driver download would not have a prebuilt driver for a custom WSL2 kernel (my expectation, not verified), and building one offline is not realistic before the demo.

## Other constraints
- Falco would need its image (and rules) available to the cluster; the offline rehearsal (`F12/U6_offline_rehearsal.md`) relied on locally cached images, and no Falco image is cached (not checked: I did not search the local registry).
- Falco would run privileged (or with BPF, PERFMON and SYS_RESOURCE capabilities); the Security Agent would then need its Falco mode switched from the replay fixture to live events, a change in values and behaviour that has never been run here.
- Even with Falco, an idle workload may still have 0 to 2 events per window and so the same standing 0.45 (`08-security-045/REPORT.md`); this is not verified.
- `AGENTS.md` says Falco eBPF inside k3d on Docker Desktop is unreliable; this check does not contradict it: it shows the prerequisites for the modern probe are present, not that Falco works.

## Verdict
Feasible in principle with the modern eBPF probe (kernel 6.18, BTF present); not demonstrated. Not to be installed before the demo (owner rule). A first experiment after the demo would be a single privileged Falco DaemonSet with the modern probe on one agent node, watching whether it loads and emits events for a write loop in a scratch pod.
