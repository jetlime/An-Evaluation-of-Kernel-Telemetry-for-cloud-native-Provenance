#include "common_shared_uheaders.h"
#include "getpgid_kprobe_security.skel.h"

int main()
{
	U_LOADER(getpgid,kprobe_security)

cleanup:
	CLEAN_UP(getpgid,kprobe_security)
}
