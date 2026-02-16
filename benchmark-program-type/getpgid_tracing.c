#include "common_shared_uheaders.h"
#include "getpgid_tracing.skel.h"

int main()
{
	U_LOADER(getpgid,tracing)

cleanup:
	CLEAN_UP(getpgid,tracing)
}
