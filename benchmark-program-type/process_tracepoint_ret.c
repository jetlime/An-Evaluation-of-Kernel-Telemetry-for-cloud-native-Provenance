#include "common_shared_uheaders.h"
#include "process_tracepoint_ret.skel.h"

int main()
{
	U_LOADER(process,tracepoint_ret)

cleanup:
	CLEAN_UP(process,tracepoint_ret)
}
