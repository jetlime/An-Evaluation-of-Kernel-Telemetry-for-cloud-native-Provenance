iter=50000

helper() {
    for (( i=0; i < $iter; i++ )); do
        /bin/echo $i > /dev/null
    done
}

helper &
wait