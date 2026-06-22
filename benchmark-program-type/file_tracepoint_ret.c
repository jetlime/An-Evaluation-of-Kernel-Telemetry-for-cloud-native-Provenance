#include "common_shared_uheaders.h"
#include "file_tracepoint_ret.skel.h"

int main()
{
	U_LOADER(file,tracepoint_ret)

cleanup:
	CLEAN_UP(file,tracepoint_ret)
}
