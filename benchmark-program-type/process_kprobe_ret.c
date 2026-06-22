#include "common_shared_uheaders.h"
#include "process_kprobe_ret.skel.h"

int main()
{
	U_LOADER(process,kprobe_ret)

cleanup:
	CLEAN_UP(process,kprobe_ret)
}
