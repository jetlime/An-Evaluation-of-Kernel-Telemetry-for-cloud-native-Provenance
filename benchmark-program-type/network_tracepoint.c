#include "common_shared_uheaders.h"
#include "network_tracepoint.skel.h"

int main()
{
	U_LOADER(network,tracepoint)

cleanup:
	CLEAN_UP(network,tracepoint)
}
