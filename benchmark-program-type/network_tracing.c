#include "common_shared_uheaders.h"
#include "network_tracing.skel.h"

int main()
{
	U_LOADER(network,tracing)

cleanup:
	CLEAN_UP(network,tracing)
}
