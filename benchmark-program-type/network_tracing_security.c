#include "common_shared_uheaders.h"
#include "network_tracing_security.skel.h"

int main()
{
	U_LOADER(network,tracing_security)

cleanup:
	CLEAN_UP(network,tracing_security)
}
