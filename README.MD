# A Study of Kernel Telemetry Options for Cloud-Native Provenance

This repository contains the source code for empirical benchmarking of four different eBPF program types, each attached to hooks triggered by file opening events. Each program is linked to a different hook point: tracepoint, Kprobe, Fprobe, and an LSM interface. The userspace program has a ``.c`` file extension, while the eBPF program loaded into the kernel has a ``.ebpf.c`` extension.

## TODOS

- clean up readme
- push to anonymous github
- clean up benchmark script
- fix section numbers in readme
- use the same method in recap-evaluation
- verify the results correspond with the recap-evaluation results
- missing results of the macro benchmark:
  - network: all
  - file all: all?
- update the section headers

## Prerequisites

To reproduce our empirical benchmarks, the following steps are required:

1. Install required libraries:

    ```bash
    sudo apt install build-essential libelf-dev pkg-config clang linux-headers-$(uname -r)
    ```

2. Install the required tools, based on your system OS:
    - ``bpftool``
    - ``docker`` & ``docker-compose``
    - ``clang``
    - ``screen``

3. Load the kernel headers of your system, required for the compilation of the eBPF programs:

    ```bash
    bpftool btf dump file /sys/kernel/btf/vmlinux format c > ./helpers/vmlinux.h
    ```

4. To use LSM probes, it is required to check if BPF LSM support is enabled on the system:

    ```bash
    $ cat /boot/config-$(uname -r) | grep BPF_LSM
    CONFIG_BPF_LSM=y
    ```

    Then, we need to check if the eBPF LSM is enabled:

    ```bash
    $ cat /sys/kernel/security/lsm
    lockdown,capability,landlock,yama,apparmor
    ```

    If the output does not include the bpf option (as shown above), modify /etc/default/grub:

    ```bash
    GRUB_CMDLINE_LINUX="lsm=lockdown,capability,landlock,yama,apparmor,bpf"
    ```

    And update the grub configuration using the ``update-grub2`` command, and restart the system.

5. To collect profiler statistics about the attached eBPF programs, it is required to enable the ``bpf_stats_enabled`` kernel configuration. It controls whether the kernel should collect statistics on BPF programs (total time spent running, number of times run...).

    Check if enabled:

    ```bash
    cat /proc/sys/kernel/bpf_stats_enabled
    ```

    If the value 0 is displayed, enable it by adding the line ``kernel.bpf_stats_enabled = 1`` into the file ``/etc/sysctl.d/99-bpf.conf``, before reloading the sysctl settings:

    ```bash
    sudo sysctl --system
    ```

For each experiment of our publication, you'll find the reproduction instructions below. All results of the experiment will be printed to stdout.

## Overhead by eBPF program type (Section 4.2)

```bash
cd ./benchmark-program-type
make
python ./benchmark.py
python ./benchmark_plot.py
```

## Overhead by filtering granularity (Section 4.3)

```bash
cd ./benchmark-filtering-location
make
python ./benchmark.py
python ./benchmark_plot.py
```

## Macro-benchmark of provenance systems and capture agents (Section 5.1 and Appendix B)

### Tools under test

Two groups of tools are evaluated. The **provenance/audit systems and kernel tracers** below are driven by `benchmark.sh`: each is installed on **its own VM**, reachable over SSH under a host alias matching the tool name (e.g. `ssh conprov` for the ConProv system). Configure these aliases in your `~/.ssh/config` and install each tool on its VM following its documentation.

| Tool | SSH alias | Capture controlled via | Installation documentation |
| ---- | --------- | ---------------------- | -------------------------- |
| CamFlow | `camflow` | `camflow -a true/false`, log at `/tmp/audit.log` | <https://camflow.org/#installation> |
| ConProv | `conprov` | `conprovd.service`, logs under `/root/conprov/*.log` | <https://github.com/XiaoXiaoGuaiXiaShi/conprov> |
| ProvBPF | `provbpf` | `provbpf` `make start/stop`, log at `/tmp/provbpf-*.log` | <https://github.com/saBPF-project/provbpf> |
| eAudit | `eaudit` | `./ecapd` (capture) + `./eaudit -I <cap> -P <log>` (offline parse), in `/root/eaudit` | <https://github.com/seclab-stonybrook/eaudit> |
| SPADE | `spade` | `./bin/spade control` (`add`/`remove` `reporter Audit` + `storage JSON output=…`), JSON graph at `/tmp/provenance.json`, in `/root/SPADE` | <https://github.com/ashish-gehani/SPADE/wiki> |
| auditd | `auditd` | `service auditd start/stop` + `auditctl` syscall rules, log at `/var/log/audit/audit.log` | Pre-installed (stock Linux Audit daemon); <https://github.com/linux-audit/audit-userspace/wiki> |
| LTTng | `lttng` | `lttng create/enable-event --kernel --syscall --all/start/stop`, CTF trace at `/tmp/macro-lttng-trace` | <https://lttng.org/docs/v2.15/> |

The **capture agents** below are measured on the host (workload in Docker) by a standalone harness — they are *not* driven by `benchmark.sh`; auditd and LTTng above double as capture agents in that comparison:

| Tool | Capture controlled via | Installation documentation |
| ---- | ---------------------- | -------------------------- |
| sysdig | `sysdig -w <trace> --modern-bpf` (capture, syscall events only) + `sysdig -r <trace>` (offline count), SIGTERM to stop, trace at `traces/sysdig/*.log` | <https://github.com/draios/sysdig/wiki/How-to-Install-Sysdig-for-Linux> |
| Tetragon | `tetragon.service` (systemd start/stop) + tracing policy in `/etc/tetragon/tetragon.tp.d/`, JSON export at `traces/tetragon/*.log` (path set via `/etc/tetragon/tetragon.conf.d/export-filename`) | <https://tetragon.io/docs/installation/> |
| Tracee | `./tracee --events syscalls -o table:<log>` (capture), SIGTERM to stop, log at `traces/tracee/*.log` | <https://aquasecurity.github.io/tracee/latest/docs/install/> |

### Run the benchmarking

You can now run the benchmarking experiment from the `./benchmark-macro` folder. It iterates over the seven tools and three activity contexts, storing the raw captures under `results/graphs/` and the measurements in `results/overhead.csv` and `results/graph_size.csv`:

```bash
cd ./benchmark-macro
bash ./benchmark.sh                 # all seven tools, all three contexts
bash ./benchmark.sh eaudit          # or a single tool
bash ./benchmark.sh -c file,network # or selected contexts, all tools
```

### Plot the results

Once the sweep has completed, render the Section 5.1 figure (`results/macro_benchmark.pdf` / `.png`) for the five **provenance/audit systems** (CamFlow, ConProv, ProvBPF, eAudit, SPADE). It has two sub-figures: the per-context capture overhead, and a stacked bar plot of the nodes (solid) and edges (hatched) of each captured graph, with the estimated log loss stacked in grey on top:

- provenance systems plot:

```bash
../benchmark-program-type/venv/bin/python ./plot.py
```

- capture agents plot (`results/macro_benchmark_capture.pdf`; covers sysdig, Tracee, Tetragon, auditd and LTTng):

```bash
../benchmark-program-type/venv/bin/python ./plot_capture.py
```
