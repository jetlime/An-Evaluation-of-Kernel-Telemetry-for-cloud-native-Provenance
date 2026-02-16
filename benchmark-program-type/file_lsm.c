#include "common_shared_uheaders.h"
#include "file_lsm.skel.h"

int main()
{
	U_LOADER(file,lsm)

cleanup:
	CLEAN_UP(file,lsm)
}
