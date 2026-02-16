#include "common_shared_uheaders.h"
#include "process_kprobe_security.skel.h"

int main()
{
	U_LOADER(process,kprobe_security)

cleanup:
	CLEAN_UP(process,kprobe_security)
}
