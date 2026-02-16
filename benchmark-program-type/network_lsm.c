#include "common_shared_uheaders.h"
#include "network_lsm.skel.h"

int main()
{
	U_LOADER(network,lsm)

cleanup:
	CLEAN_UP(network,lsm)
}
