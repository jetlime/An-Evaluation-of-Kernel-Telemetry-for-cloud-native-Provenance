#include "common_shared_uheaders.h"
#include "getpgid_tracing_ret.skel.h"

int main()
{
	U_LOADER(getpgid,tracing_ret)

cleanup:
	CLEAN_UP(getpgid,tracing_ret)
}
