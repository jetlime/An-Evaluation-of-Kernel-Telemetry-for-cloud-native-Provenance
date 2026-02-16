#include "common_shared_headers.h"


SEC("lsm/task_alloc")
int BPF_PROG(lsm_task_alloc, struct task_struct *task) {
    if (task->flags & PF_KTHREAD)
    {
        return 0;
    }
    FUNC_BODY()
}

LICENSE()
