#include "common_shared_uheaders.h"
#include "network_kprobe_security.skel.h"

int main()
{
	U_LOADER(network,kprobe_security)

cleanup:
	CLEAN_UP(network,kprobe_security)
}
