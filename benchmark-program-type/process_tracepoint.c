#include "common_shared_uheaders.h"
#include "process_tracepoint.skel.h"

int main()
{
	U_LOADER(process,tracepoint)

cleanup:
	CLEAN_UP(process,tracepoint)
}
