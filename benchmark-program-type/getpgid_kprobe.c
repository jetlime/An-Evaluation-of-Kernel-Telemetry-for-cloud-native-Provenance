#include "common_shared_uheaders.h"
#include "getpgid_kprobe.skel.h"

int main()
{
	U_LOADER(getpgid,kprobe)

cleanup:
	CLEAN_UP(getpgid,kprobe)
}
