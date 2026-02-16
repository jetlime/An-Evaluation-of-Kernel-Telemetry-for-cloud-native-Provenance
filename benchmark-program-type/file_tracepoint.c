#include "common_shared_uheaders.h"
#include "file_tracepoint.skel.h"

int main()
{
	U_LOADER(file,tracepoint)

cleanup:
	CLEAN_UP(file,tracepoint)
}
