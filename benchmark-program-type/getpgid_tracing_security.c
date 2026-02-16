#include "common_shared_uheaders.h"
#include "getpgid_tracing_security.skel.h"

int main()
{
	U_LOADER(getpgid,tracing_security)

cleanup:
	CLEAN_UP(getpgid,tracing_security)
}
