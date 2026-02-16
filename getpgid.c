#include <unistd.h>
#include <sys/syscall.h>

int main(void) {
    for (int i = 0; i < 50000; ++i) {
        syscall(SYS_getpgid, 1);
        sleep(0.002);
    }
    return 0;
}
