#include "common_shared_uheaders.h"
#include "network_tracing_ret.skel.h"

int main()
{
	U_LOADER(network,tracing_ret)

cleanup:
	CLEAN_UP(network,tracing_ret)
}
