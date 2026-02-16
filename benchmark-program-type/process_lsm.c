#include "common_shared_uheaders.h"
#include "process_lsm.skel.h"

int main()
{
	U_LOADER(process,lsm)

cleanup:
	CLEAN_UP(process,lsm)
}
