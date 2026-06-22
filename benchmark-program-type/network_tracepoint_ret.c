#include "common_shared_uheaders.h"
#include "network_tracepoint_ret.skel.h"

int main()
{
	U_LOADER(network,tracepoint_ret)

cleanup:
	CLEAN_UP(network,tracepoint_ret)
}
