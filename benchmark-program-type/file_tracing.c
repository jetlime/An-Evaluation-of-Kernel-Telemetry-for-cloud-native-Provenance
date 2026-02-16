#include "common_shared_uheaders.h"
#include "file_tracing.skel.h"

int main()
{
	U_LOADER(file,tracing)

cleanup:
	CLEAN_UP(file,tracing)
}
