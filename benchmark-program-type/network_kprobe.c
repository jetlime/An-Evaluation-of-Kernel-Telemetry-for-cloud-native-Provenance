#include "common_shared_uheaders.h"
#include "network_kprobe.skel.h"

int main()
{
	U_LOADER(network,kprobe)

cleanup:
	CLEAN_UP(network,kprobe)
}
