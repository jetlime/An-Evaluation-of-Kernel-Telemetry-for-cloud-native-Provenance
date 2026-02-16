# A Study of Kernel Telemetry Options for Cloud-Native Provenance

This repository contains the source code for empirical benchmarking of four different eBPF program types, each attached to hooks triggered by file opening events. Each program is linked to a different hook point: tracepoint, Kprobe, Fprobe, and an LSM interface. The userspace program has a ``.c`` file extension, while the eBPF program loaded into the kernel has a ``.ebpf.c`` extension.

> [!NOTE]
>
> The following programs and instructions have only been tested on Debian 6.1.129-1 (2025-03-06) x86_64 GNU/Linux.

# Prerequisites

To reproduce our empirical benchmarks, the following steps are required:

1. Install required libraries:

    ```bash
    $ sudo apt install build-essential libelf-dev pkg-config clang linux-headers-$(uname -r)
    ```

2. Install the required tools, based on your system OS:
    - ``bpftool``
    - ``docker`` & ``docker-compose``
    - ``clang``
    - ``screen``

3. Load the kernel headers of your system, required for the compilation of the eBPF programs:

    ```bash
    $ bpftool btf dump file /sys/kernel/btf/vmlinux format c > ./helpers/vmlinux.h
    ```

4. To use LSM probes, it is required to check if BPF LSM support is enabled on the system:

    ```bash
    $ cat /boot/config-$(uname -r) | grep BPF_LSM
    CONFIG_BPF_LSM=y
    ```

    The, we need to check if the eBPF LSM is enabled:

    ```bash
    $ cat /sys/kernel/security/lsm
    lockdown,capability,landlock,yama,apparmor
    ```

    If the output does not include the bpf option (as shown above), modify /etc/default/grub:


    ```bash
    GRUB_CMDLINE_LINUX="lsm=ndlock,lockdown,yama,integrity,apparmor,bpf"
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

6. (Optional) to reproduce the networking activity load, it is necessary to connect a secondary machine acting as a client, which will send the networking lnt variable define the IP address of the secondary machine, aoad, on which the ``httperf`` tool is installed. The secondary machine shall also have started an ssh server accessible via the main host. On your main machine, as an environment variable, define the ssh command to access the secondary machine via the main machine and the networking interface of your main host on which the secondary machine is connected to (by correspondly setting the ``SSH_CMD_CONNECT_CLIENT`` and ``NET_INTERFACE`` environment variables). For instance:

    ```bash
    export SSH_CMD_CONNECT_CLIENT="ssh user@<ip_of_client_host>"
    export IP_ADDR_CMD=<ip_of_server_host>
    ```

For each experiment of our publication, you'll find the repdoction instructions below. All results of the experiment will be printed to stdout. 

# eBPF-based capture overhead (Section 3)

```bash
$ cd ./benchmark-program-type
$ make
$ python ./benchmark.py
$ python ./benchmark_plot.py
```

# eBPF-based capture granularity (Section 4)

```bash
$ cd ./benchmark-filtering-location
$ sudo make
$ screen -S experiment
$ sudo -E bash ./benchmark.sh
# press CTRL a + d
# exit the ssh connection to the machine
$ exit
```

# Macro-benchmark of tool capture layers (Section 5.4)

For this experiment, it is first required to install all capture libraries and provenance systems which are hereby being evaluated, while being located in the ``./benchmark-macro/`` folder:

## Sysdig (version 0.40.1):

Source code: https://github.com/draios/sysdig
Documentation: https://docs.sysdig.com/en/sysdig-secure/configure-classic-agent/

To install Sysdig, execute:

```bash
$ wget https://github.com/draios/sysdig/releases/download/0.40.1/sysdig-0.40.1-x86_64.deb
$ sudo apt install ./sysdig
$ rm ./sysdig-0.40.1-x86_64.deb
```

## Tetragon (version 1.5.0):

Source code: 
Documentation: https://tetragon.io/docs/

To install Tetragon, execute:


```bash
$ curl -LO https://github.com/cilium/tetragon/releases/download/v1.5.0/tetragon-v1.5.0-amd64.tar.gz
$ tar -xvf tetragon-v1.5.0-amd64.tar.gz
$ cd tetragon-v1.5.0-amd64/
$ sudo ./install.sh
$ cd ../ ; rm -rf ./tetragon-v1.5.0-amd64 ; rm ./tetragon-v1.5.0-amd64.tar.gz
```

## Sysflow (version 0.7.0)

Source code: https://github.com/sysflow-telemetry/sf-deployments
Documentation: https://sysflow.readthedocs.io/en/latest/

To install Sysflow, execute:

```bash
$ mkdir sysflow ; cd sysflow
$ sudo apt-get -y install linux-headers-$(uname -r)
$ git clone https://github.com/sysflow-telemetry/sf-deployments.git
$ cd sf-deployments/docker
# set ebpf-based capture, by setting DRIVER_TYPE configuration flag to ebpf-core in ./config/.env.collector
$ nano ./config/.env.collector
# modify the docker-compose.collector.yml file to set the environment.OUTPUT variable to the $(pwd)/benchmark-macro//traces/ folder  
$ yq -y -i '.services."sf-collector".volumes[-1] = "$(pwd)/benchmark-macro/traces/sysflow/tmp:/mnt/data"' ./sysflow/sf-deployments/docker/docker-compose.collector.yml
```

## eAudit

Source code: https://github.com/seclab-stonybrook/eaudit

```bash
$ mkdir ./eaudit
$ git clone https://github.com/seclab-stonybrook/eaudit ./eaudit
$ cd eaudit
$ make all
# instal bcc (for debian)
$ echo deb http://cloudfront.debian.net/debian sid main >> /etc/apt/sources.list
$ sudo apt-get install -y bpfcc-tools libbpfcc libbpfcc-dev linux-headers-$(uname -r)
```

## Tracee (version 0.23.2)

```bash
$ wget https://github.com/aquasecurity/tracee/releases/download/v0.23.2/tracee-x86_64.v0.23.2.tar.gz
$ tar -xvzf tracee-x86_64.v0.23.2.tar.gz
$ mkdir ./tracee
$ mkdir ./tracee/signatures
$ mv ./dist/signatures/ ./tracee/signatures/
$ mv ./dist/tracee ./tracee/tracee
$ rm -rf ./dist
$ rm tracee-x86_64.v0.23.2.tar.gz
$ rm LICENSE
```

## Run the benchmarking

You can now run the benchmarking experiment:

```bash 
$ cd ./benchmark-macro
$ screen -S experiment
$ sudo -E bash ./benchmark.sh
# press CTRL a + d
# exit the ssh connection to the machine
$ exit
```

We performed further analysis of the output traces to quantify the loss of traces of these evalutated tools. Further information can be found in [./benchmark-macro/log-loss/README.MD](././benchmark-macro/log-loss/README.MD).
