#include "common_shared_uheaders.h"
#include "process_kprobe.skel.h"

int main()
{
	U_LOADER(process,kprobe)

cleanup:
	CLEAN_UP(process,kprobe)
}
