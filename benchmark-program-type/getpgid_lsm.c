#include "common_shared_uheaders.h"
#include "getpgid_lsm.skel.h"

int main()
{
	U_LOADER(getpgid,lsm)

cleanup:
	CLEAN_UP(getpgid,lsm)
}
