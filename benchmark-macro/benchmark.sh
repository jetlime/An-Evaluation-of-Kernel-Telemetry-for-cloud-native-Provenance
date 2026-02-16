RUNS=10

SSH_CMD_CONNECT_CLIENT="ssh paul@10.193.192.112 -p 443"
NET_INTERFACE="enp11s0f0"
programs=("tracee" "eaudit" "sysdig" "tetragon" "sysflow")

start_docker_services() {
   docker compose -f ../docker-compose-prog-type-benchmark.yml up -d > /dev/null 2>&1
}
stop_docker_services() {
   docker compose -f ../docker-compose-prog-type-benchmark.yml down > /dev/null 2>&1
}

run_tracing_program() {
    local PROGRAM=$1
    local ACTIVITY_CONTEXT=$2
    local PID

    case "$PROGRAM" in
        tracee)
            sudo rm /home/paul/ebpf-benchmark/benchmark-macro/traces/tracee/"$ACTIVITY_CONTEXT".log
            PID=$(sudo sh -c "sudo ./tracee/tracee --events syscalls -o table:/home/paul/ebpf-benchmark/benchmark-macro/traces/tracee/"$ACTIVITY_CONTEXT".log > /dev/null 2>&1 & echo \$!")
            ;;
        sysflow)
            sudo rm /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/"$ACTIVITY_CONTEXT".log
            sudo mkdir /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/tmp
            docker compose -f ./sysflow/sf-deployments/docker/docker-compose.collector.yml up -d > /dev/null 2>&1
            ;;
        eaudit)
            PID=$(sudo sh -c "cd ./eaudit/ ; sudo ./ecapd -c /home/paul/ebpf-benchmark/benchmark-macro/traces/eaudit/$ACTIVITY_CONTEXT.out > /dev/null 2>&1 & echo \$!")
            ;;
        sysdig)
            sudo rm /home/paul/ebpf-benchmark/benchmark-macro/traces/sysdig/"$ACTIVITY_CONTEXT".log
            PID=$(sudo sh -c "sysdig -w /home/paul/ebpf-benchmark/benchmark-macro/traces/sysdig/${ACTIVITY_CONTEXT}.log --modern-bpf evt.type!=drop and evt.type!=switch and evt.type!=scapevent and evt.type!=signaldeliver and evt.type!=procinfo and evt.type!=cpu_hotplug and evt.type!=k8s and evt.type!=tracer and evt.type!=mesos and evt.type!=notification and evt.type!=infra and evt.type!=page_fault and evt.type!=pluginevent and evt.type!=container and evt.type!=useradded and evt.type!=userdeleted and evt.type!=groupadded and evt.type!=groupdeleted and evt.type!=asyncevent and evt.type!=procexit and evt.type!=sched_switch and evt.type!=signal_deliver > /dev/null 2>&1 & echo \$!")
            ;;
        tetragon)
            sudo rm /home/paul/ebpf-benchmark/benchmark-macro/traces/tetragon/"$ACTIVITY_CONTEXT".log
            sudo rm  /etc/tetragon/tetragon.tp.d/*
            echo "/home/paul/ebpf-benchmark/benchmark-macro/traces/tetragon/$ACTIVITY_CONTEXT.log" | sudo tee /etc/tetragon/tetragon.conf.d/export-filename > /dev/null
            echo "666" | sudo tee /etc/tetragon/tetragon.conf.d/export-file-perm > /dev/null
            sudo cp /home/paul/ebpf-benchmark/benchmark-macro/tetragon/all.yaml /etc/tetragon/tetragon.tp.d/
	        echo "20480" | sudo tee /etc/tetragon/tetragon.conf.d/export-file-max-size-mb > /dev/null
            sudo systemctl enable tetragon
            sudo systemctl start tetragon
            ;;

        *)
            echo "Unsupported program: $PROGRAM"
            return 1
            ;;
    esac
    # Await the eBPF profiler to start tracing
    sleep 400
    echo "$PID"
}

stop_tracing_program() {
    local PROGRAM=$1
    local PID=$2

    case "$PROGRAM" in
        tracee)
            sudo kill -15 $PID
            ;;
        sysflow)
            docker compose -f ./sysflow/sf-deployments/docker/docker-compose.collector.yml down > /dev/null 2>&1
            ;;

        eaudit)
            sudo kill -15 $PID
            sudo pkill -f "eauditd.py"
            ;;

        sysdig)
            sudo kill -15 $PID
            ;;

        tetragon)
            sudo systemctl stop tetragon
            sudo systemctl disable tetragon
            ;;

        *)
            echo "Unsupported program: $PROGRAM"
            return 1
            ;;
    esac
}

parse_tracing_output() {
    local PROGRAM=$1
    local ACTIVITY_CONTEXT=$2
    local overhead=$3
    local written_traces

    # Await the eBPF profiler to finish
    sleep 30

    case "$PROGRAM" in
        tracee)
            written_traces=$(cat /home/paul/ebpf-benchmark/benchmark-macro/traces/tracee/$ACTIVITY_CONTEXT.log | wc -l)
            ;;
        sysflow)
            i=1; for d in /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/tmp/*; do docker run --rm -v /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow:/home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow sysflowtelemetry/sysprint "$d" -o csv -w /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/part"$i"; i=$((i+1)); done
            head -n 1 /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/part1 > /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/$ACTIVITY_CONTEXT.log
            for f in /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/part*; do
                tail -n +2 "$f" >> ./traces/sysflow/$ACTIVITY_CONTEXT.log
            done
            written_traces=$(cat /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/$ACTIVITY_CONTEXT.log | wc -l)
            sudo rm -rf /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/tmp
            sudo rm -rf /home/paul/ebpf-benchmark/benchmark-macro/traces/sysflow/part*
            ;;

        eaudit)
            cd ./eaudit/ ; sudo ./eaudit -I /home/paul/ebpf-benchmark/benchmark-macro/traces/eaudit/$ACTIVITY_CONTEXT.out -P /home/paul/ebpf-benchmark/benchmark-macro/traces/eaudit/$ACTIVITY_CONTEXT.log > /dev/null 2>&1
            written_traces=$(cat /home/paul/ebpf-benchmark/benchmark-macro/traces/eaudit/$ACTIVITY_CONTEXT.log | wc -l)
            sudo rm /home/paul/ebpf-benchmark/benchmark-macro/traces/eaudit/$ACTIVITY_CONTEXT.out
            cd ../
            ;;

        sysdig)
            written_traces=$(sudo sysdig -r /home/paul/ebpf-benchmark/benchmark-macro/traces/sysdig/$ACTIVITY_CONTEXT.log | wc -l)
            ;;

        tetragon)
            written_traces=$(cat /home/paul/ebpf-benchmark/benchmark-macro/traces/tetragon/$ACTIVITY_CONTEXT.log | wc -l)
            ;;

        *)
            echo "Unsupported program: $PROGRAM"
            return 1
            ;;
    esac
    # # Extract the run count and run time from the eBPF program list, normalised over the number of experimental runs
    # Count number of trace lines written (assuming json is line-delimited)
    trace_file="/home/paul/ebpf-benchmark/benchmark-macro/traces/${PROGRAM}/$ACTIVITY_CONTEXT.log"
    written_traces_avg=$(awk -v var1=$written_traces -v var2=$RUNS 'BEGIN { print  ( ( var1 - 1 )/ var2 ) }')
    total_size=$(stat --format=%s "$trace_file")
    average_size=$((total_size / written_traces))
    printf "%-30s %-35s %-15s %-15s %-15s\n" "$PROGRAM" "+$overhead%" "$written_traces_avg" "$total_size" "$average_size"
}


echo "1. File Activity Context:"
start_docker_services
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS docker exec bash-shell ./postmark > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell ./postmark 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s %-15s\n" "Prog. type" "Perf. overhead" "Written traces" "Total size" "Avg. bytes per event"
for PROGRAM in "${programs[@]}"
do
   PID=$(run_tracing_program "$PROGRAM" "file")
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell ./postmark 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stop_tracing_program "$PROGRAM" "$PID"
   parse_tracing_output "$PROGRAM" "file" "$overhead"
done
stop_docker_services

echo "2. Process Activity Context:"
start_docker_services
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS docker exec bash-shell bash ./shbm.sh 2>&1 > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell bash ./shbm.sh 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s %-15s\n" "Prog. type" "Perf. overhead" "Written traces" "Total size" "Avg. bytes per event"
for PROGRAM in "${programs[@]}"
do
   PID=$(run_tracing_program "$PROGRAM" "process")
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS docker exec bash-shell bash ./shbm.sh 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stop_tracing_program "$PROGRAM" "$PID"
   parse_tracing_output "$PROGRAM" "process" "$overhead"
done
stop_docker_services

echo "3. Network Activity Context:"
# Find the IP address of the client machine
IP_ADDR_CLIENT=$(ip addr show $NET_INTERFACE | grep -oP '(?<=inet\s)\d+(\.\d+){3}')
start_docker_services
# Dry-run to remove cache-based bias
sudo perf stat -e duration_time -r $RUNS httperf --server 0.0.0.0 --port 8000 --num-conns 50000 2>&1 > /dev/null 2>&1
# Baseline run
output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 > /dev/null 2>&1" 2>&1)
baseline_mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')

printf "%-30s %-35s\n" "Baseline mean duration_time:" "$baseline_mean"
printf "%-30s %-35s %-15s %-15s %-15s\n" "Prog. type" "Perf. overhead" "Written traces" "Total Size" "Avg. bytes per event"
for PROGRAM in "${programs[@]}"
do
   PID=$(run_tracing_program "$PROGRAM" "network")
   # Measure the run time of the activity context
   output=$(sudo perf stat -e duration_time -r $RUNS sudo -u paul $SSH_CMD_CONNECT_CLIENT "httperf --server $IP_ADDR_CLIENT --port 8000 --num-conns 50000 > /dev/null 2>&1" 2>&1)
   mean=$(echo "$output" | grep "duration_time" | awk '{print $1}')
   overhead=$(awk -v mean=$(echo "$mean" | tr -d ',') -v baseline=$(echo "$baseline_mean" | tr -d ',') 'BEGIN {print ((mean - baseline) / baseline) * 100}')
   stop_tracing_program "$PROGRAM" "$PID"
   parse_tracing_output "$PROGRAM" "network" "$overhead"
done
stop_docker_services

