RUNS=10
programs=("kprobe" "tracing" "tracepoint" "lsm" "tracing_security" "kprobe_security")

SSH_CMD_CONNECT_CLIENT="ssh paul@192.168.1.112 -p 443"
NET_INTERFACE="enp11s0f0"

mkdir -p ./traces/file
mkdir -p ./traces/network
mkdir -p ./traces/process
mkdir -p ./traces/getpgid

start_docker_services() {
   docker compose -f ../docker-compose-prog-type-benchmark.yml up -d > /dev/null 2>&1
}
stop_docker_services() {
   docker compose -f ../docker-compose-prog-type-benchmark.yml down > /dev/null 2>&1
}

echo "1. getpgid"
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS -j ../getpgid 2>&1)
baseline_mean=$(echo "$output" | jq -r '."counter-value"')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
for PROGRAM in "${programs[@]}"
do
   sudo ./getpgid_"$PROGRAM" &
   PID=$!
   # Await the eBPF profiler to start tracing
   sleep 10
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS -j ../getpgid 2>&1)
   mean=$(echo "$output" | jq -r '."counter-value"')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   std_p=$(echo "$output" | grep "duration_time" | grep -oP '\(\s*\+-\s*\K[0-9.]+')
   std=$(awk -v p="$std_p" -v m="$(echo "$mean" | tr -d ',')" -v b="$(echo "$baseline_mean" | tr -d ',')" 'BEGIN { printf "%.2f%%", p * m / b }')
   # Await the eBPF profiler to finish
   sleep 10
   # Parse the list of eBPF programs
   ebpf_prog_list=$(sudo bpftool prog list)
   sudo kill -15 $PID
   # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
   total_bpf_run_cnt=0
   SEARCH_PROGRAM="${PROGRAM%%_*}"
   mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${SEARCH_PROGRAM}).*?(?=\s\d+:|$)")
   for entry in "${entries[@]}"; do
      run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
      ((total_bpf_run_cnt+=run_cnt))
   done
   total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
   written_traces=$(wc -l < ./traces/file/$PROGRAM.log)
   written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
   printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $std)" "$total_bpf_run_cnt" "$written_traces_abs"
   sleep 10
done


# echo "1. File Activity Context:"
# start_docker_services
# # Dry-run to remove cache-based bias
# sudo perf stat -e duration_time -r $RUNS docker exec bash-shell postmark > /dev/null 2>&1
# # Baseline run
# output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell postmark 2>&1)
# baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
# printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
# printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
# for PROGRAM in "${programs[@]}"
# do
#    sudo ./file_"$PROGRAM" &
#    PID=$!
#    # Await the eBPF profiler to start tracing
#    sleep 10
#    # Measure the run time of the activity context
#    output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell postmark 2>&1)
#    mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
#    overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
#    std_p=$(echo "$output" | grep "duration_time" | grep -oP '\(\s*\+-\s*\K[0-9.]+')
#    std=$(awk -v p="$std_p" -v m="$(echo "$mean" | tr -d ',')" -v b="$(echo "$baseline_mean" | tr -d ',')" 'BEGIN { printf "%.2f%%", p * m / b }')
#    # Await the eBPF profiler to finish
#    sleep 10
#    # Parse the list of eBPF programs
#    ebpf_prog_list=$(sudo bpftool prog list)
#    sudo kill -15 $PID
#    # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
#    total_bpf_run_cnt=0
#    SEARCH_PROGRAM="${PROGRAM%%_*}"
#    mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${SEARCH_PROGRAM}).*?(?=\s\d+:|$)")
#    for entry in "${entries[@]}"; do
#       run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
#       ((total_bpf_run_cnt+=run_cnt))
#    done
#    total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
#    written_traces=$(wc -l < ./traces/file/$PROGRAM.log)
#    written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
#    printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $std)" "$total_bpf_run_cnt" "$written_traces_abs"
#    sleep 10
# done
# stop_docker_services

# echo "2. Process Activity Context:"
# start_docker_services
# # Dry-run to remove cache-based bias
# sudo perf stat -e duration_time -r $RUNS docker exec bash-shell bash ./shbm.sh 2>&1 > /dev/null 2>&1
# # Baseline run
# output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell bash ./shbm.sh 2>&1)
# baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
# printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
# printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
# for PROGRAM in "${programs[@]}"
# do
#    sudo ./process_"$PROGRAM" &
#    PID=$!
#    # Await the eBPF profiler to start tracing
#    sleep 10
#    # Measure the run time of the activity context
#    output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell bash ./shbm.sh 2>&1)
#    mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
#    overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
#    std_p=$(echo "$output" | grep "duration_time" | grep -oP '\(\s*\+-\s*\K[0-9.]+')
#    std=$(awk -v p="$std_p" -v m="$(echo "$mean" | tr -d ',')" -v b="$(echo "$baseline_mean" | tr -d ',')" 'BEGIN { printf "%.2f%%", p * m / b }')
#    # Await the eBPF profiler to finish
#    sleep 10
#    # Parse the list of eBPF programs
#    ebpf_prog_list=$(sudo bpftool prog list)
#    sudo kill -15 $PID
#    # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
#    total_bpf_run_cnt=0
#    SEARCH_PROGRAM="${PROGRAM%%_*}"
#    mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${SEARCH_PROGRAM}).*?(?=\s\d+:|$)")
#    for entry in "${entries[@]}"; do
#       run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
#       ((total_bpf_run_cnt+=run_cnt))
#    done
#    total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
#    written_traces=$(wc -l < ./traces/process/$PROGRAM.log)
#    written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
#    printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $std%)" "$total_bpf_run_cnt" "$written_traces_abs"
#    sleep 10
# done
# stop_docker_services


# echo "3. Network Activity Context:"
# # Find the IP address of the client machine
# IP_ADDR_CLIENT=$(ip addr show $NET_INTERFACE | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
# start_docker_services
# # Dry-run to remove cache-based bias
# sudo perf stat -e duration_time -r $RUNS httperf --server 0.0.0.0 --port 8000 --num-conns 50000 2>&1 > /dev/null 2>&1
# # Baseline run
# output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 > /dev/null 2>&1" 2>&1)
# baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')

# printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
# printf "%-30s %-35s %-15s %-15s\n" "Prog. type" "Perf. overhead" "eBPF run count" "Written traces"
# for PROGRAM in "${programs[@]}"
# do
#    sudo ./network_"$PROGRAM" &
#    PID=$!
#    # Await the eBPF profiler to start tracing
#    sleep 10
#    # Measure the run time of the activity context
#    output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 > /dev/null 2>&1" 2>&1)
#    mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
#    overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
#    stddev_percentage=$(echo "$output" | grep "duration_time" | awk '{print $6}' | sed 's/.$//')
#    # represent in milliseconds
#    stddev_ns=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print (( stddev_percentage / 100) * mean )}' | cut -d. -f1)
#    higher_bound_ns=$(awk -v stddev=$stddev_ns -v mean=$(echo "$mean" | tr -d ',')  'BEGIN {print ( mean + stddev )}')
#    overhead_max=$(awk -v mean=$higher_bound_ns -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
#    overhead_diff=$(awk -v overhead_max=$overhead_max -v overhead=$overhead 'BEGIN {print (overhead_max - overhead)}')
#    stddev_ms=$(awk -v stddev_percentage=$stddev_percentage -v mean=$(echo "$mean" | tr -d ',') 'BEGIN {print ((( stddev_percentage / 100) * mean ) / 1000000 )}' | cut -d. -f1)
#    # Await the eBPF profiler to finish
#    sleep 10
#    # Parse the list of eBPF programs
#    ebpf_prog_list=$(sudo bpftool prog list)
#    sudo kill -15 $PID
#    # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
#    total_bpf_run_cnt=0
#    mapfile -t entries < <(echo "$ebpf_prog_list" | grep -oP "\d+: (${PROGRAM}).*?(?=\s\d+:|$)")
#    for entry in "${entries[@]}"; do
#       run_cnt=$(echo "$entry" | grep -oP 'run_cnt\s+\K\d+')
#       ((total_bpf_run_cnt+=run_cnt))
#    done
   
#    total_bpf_run_cnt=$(awk -v var1=$total_bpf_run_cnt -v var2=$RUNS 'BEGIN { print  ( var1 / var2 ) }')
#    written_traces=$(wc -l < ./traces/network/$PROGRAM.log)
#    written_traces_abs=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 2 )/ var2 ) }')
#    printf "%-30s %-35s %-15s %-15s\n" $PROGRAM "+$overhead% (+/- $stddev_ms ms / +/- $overhead_diff%)" "$total_bpf_run_cnt" "$written_traces_abs"
#    sleep 10
# done
# stop_docker_services
