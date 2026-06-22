#include "common_shared_uheaders.h"
#include "getpgid_tracepoint_ret.skel.h"

int main()
{
	U_LOADER(getpgid,tracepoint_ret)

cleanup:
	CLEAN_UP(getpgid,tracepoint_ret)
}
