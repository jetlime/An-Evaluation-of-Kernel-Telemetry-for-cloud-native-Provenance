#include "common_shared_uheaders.h"
#include "process_tracing.skel.h"

int main()
{
	U_LOADER(process,tracing)

cleanup:
	CLEAN_UP(process,tracing)
}
