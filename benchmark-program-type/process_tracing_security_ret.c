#include "common_shared_uheaders.h"
#include "process_tracing_security_ret.skel.h"

int main()
{
	U_LOADER(process,tracing_security_ret)

cleanup:
	CLEAN_UP(process,tracing_security_ret)
}
