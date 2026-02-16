RUNS=10
programs=("tracepoint" "kprobe" "tracing" "lsm")

SSH_CMD_CONNECT_CLIENT="ssh paul@192.168.1.112 -p 443"
NET_INTERFACE="enp11s0f0"

start_docker_services() {
   docker compose -f ../docker-compose-collection-granularity-benchmark.yml up -d > /dev/null 2>&1
}
stop_docker_services() {
   docker compose -f ../docker-compose-collection-granularity-benchmark.yml down > /dev/null 2>&1
}


# Pre-BPF, which only concerns LSM programs
echo "1. File Activity Context:"
start_docker_services
# Get cgroup of the containers that shall be tracked
containerpid_bash_shell=$(docker inspect bash-shell-tracked --format '{{.State.Pid}}')
cg_bash_shell=$(awk -F: '{print $3}' /proc/$containerpid_bash_shell/cgroup)

# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
sudo ./pre_file_lsm /sys/fs/cgroup/$cg_bash_shell &
PID=$!
# Await the eBPF profiler to start tracing
sleep 10
# Measure the run time of the activity context
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" 2>&1)
mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
# represent in milliseconds
stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
# Await the eBPF profiler to finish
sleep 10
# Parse the list of eBPF programs
ebpf_prog_list=$(sudo bpftool prog list)
sudo kill -15 $PID
# Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
total_bpf_run_cnt=0
mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (lsm).*?(?=\s\d+:|$)")
for entry in "${entries[@]}"; do
    run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
    ((total_bpf_run_cnt+=run_cnt))
done
total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
written_traces=$(wc -l < ./traces/filter-pre-bpf/file/lsm.log)
written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
printf "%-30s %-35s %-15s %-15s\n" LSM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
sleep 10
stop_docker_services

echo "2. Process Activity Context:"
start_docker_services
containerpid_bash_shell=$(docker inspect bash-shell-tracked --format '{{.State.Pid}}')
cg_bash_shell=$(awk -F: '{print $3}' /proc/$containerpid_bash_shell/cgroup)
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
sudo ./pre_process_lsm /sys/fs/cgroup/$cg_bash_shell & 
PID=$!
# Await the eBPF profiler to start tracing
sleep 10
# Measure the run time of the activity context
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" 2>&1)
mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
# Await the eBPF profiler to finish
sleep 10
# Parse the list of eBPF programs
ebpf_prog_list=$(sudo bpftool prog list)
sudo kill -15 $PID
# Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
total_bpf_run_cnt=0
mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (lsm).*?(?=\s\d+:|$)")
for entry in "${entries[@]}"; do
    run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
    ((total_bpf_run_cnt+=run_cnt))
done  
total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
written_traces=$(wc -l < ./traces/filter-pre-bpf/process/lsm.log)
written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
printf "%-30s %-35s %-15s %-15s\n" LSM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
sleep 10
stop_docker_services


echo "3. Network Activity Context:"
# Find the IP address of the client machine
IP_ADDR_CLIENT=$(ip addr show $NET_INTERFACE | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
start_docker_services
containerpid_web_server=$(docker inspect web-server-tracked --format '{{.State.Pid}}')
cg_web_server=$(awk -F: '{print $3}' /proc/$containerpid_web_server/cgroup)
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server 0.0.0.0 --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000 > /dev/null 2>&1" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')

printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
sudo ./pre_network_lsm /sys/fs/cgroup/$cg_web_server & 
PID=$!
# Await the eBPF profiler to start tracing
sleep 10
# Measure the run time of the activity context
output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000 > /dev/null 2>&1" 2>&1)
mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
# Await the eBPF profiler to finish
sleep 10
# Parse the list of eBPF programs
ebpf_prog_list=$(sudo bpftool prog list)
sudo kill -15 $PID
# Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
total_bpf_run_cnt=0
mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (lsm).*?(?=\s\d+:|$)")
for entry in "${entries[@]}"; do
    run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
    ((total_bpf_run_cnt+=run_cnt))
done
total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
written_traces=$(wc -l < ./traces/filter-pre-bpf/network/lsm.log)
written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 2 )/ var2 ) }')
printf "%-30s %-35s %-15s %-15s\n" LSM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
sleep 10
stop_docker_services

# In-BPF
echo "1. File Activity Context:"
start_docker_services
containerpid_bash_shell=$(docker inspect bash-shell-tracked --format '{{.State.Pid}}')
cg_bash_shell=$(awk -F: '{print $3}' /proc/$containerpid_bash_shell/cgroup)
cg_id=$(stat -Lc %i /sys/fs/cgroup$cg_bash_shell)
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ./in_file_"$PROGRAM" $cg_id &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
   # represent in milliseconds
   stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/filter-in-bpf/file/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done
stop_docker_services

echo "2. Process Activity Context:"
start_docker_services
containerpid_bash_shell=$(docker inspect bash-shell-tracked --format '{{.State.Pid}}')
cg_bash_shell=$(awk -F: '{print $3}' /proc/$containerpid_bash_shell/cgroup)
cg_id=$(stat -Lc %i /sys/fs/cgroup$cg_bash_shell)
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ./in_process_"$PROGRAM" $cg_id &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
   stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done  
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/filter-in-bpf/process/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done
stop_docker_services


echo "3. Network Activity Context:"
# Find the IP address of the client machine
IP_ADDR_CLIENT=$(ip addr show $NET_INTERFACE | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
start_docker_services
containerpid_bash_shell=$(docker inspect web-server-tracked --format '{{.State.Pid}}')
cg_bash_shell=$(awk -F: '{print $3}' /proc/$containerpid_bash_shell/cgroup)
cg_id=$(stat -Lc %i /sys/fs/cgroup$cg_bash_shell)
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server 0.0.0.0 --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000 > /dev/null 2>&1" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')

printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ./in_network_"$PROGRAM" $cg_id &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000 > /dev/null 2>&1" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
   stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done
   
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/filter-in-bpf/network/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 2 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done
stop_docker_services


# Post-BPF
echo "1. File Activity Context:"
start_docker_services
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ../benchmark-program-type-system-call-equivalence/file_"$PROGRAM" &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked ./postmark ; docker exec bash-shell-tracked ./postmark" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
   # represent in milliseconds
   stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/file/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done
stop_docker_services


echo "2. Process Activity Context:"
start_docker_services
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ../benchmark-program-type-system-call-equivalence/process_"$PROGRAM" &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sh -c "docker exec bash-shell-untracked bash ./shbm.sh ; docker exec bash-shell-tracked bash ./shbm.sh" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
   stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done  
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/process/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done
stop_docker_services


echo "3. Network Activity Context:"
# Find the IP address of the client machine
IP_ADDR_CLIENT=$(ip addr show $NET_INTERFACE | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
start_docker_services
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server 0.0.0.0 --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000" > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000 > /dev/null 2>&1" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')

printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ../benchmark-program-type-system-call-equivalence/network_"$PROGRAM" &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 ; httperf --server $IP_ADDR_CLIENT --port 8001 --num-conns 50000 > /dev/null 2>&1" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
   stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done
   
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/network/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 2 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done
stop_docker_services