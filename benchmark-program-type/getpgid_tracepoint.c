#include "common_shared_uheaders.h"
#include "getpgid_tracepoint.skel.h"

int main()
{
	U_LOADER(getpgid,tracepoint)

cleanup:
	CLEAN_UP(getpgid,tracepoint)
}
