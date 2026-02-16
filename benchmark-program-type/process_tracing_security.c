#include "common_shared_uheaders.h"
#include "process_tracing_security.skel.h"

int main()
{
	U_LOADER(process,tracing_security)

cleanup:
	CLEAN_UP(process,tracing_security)
}
