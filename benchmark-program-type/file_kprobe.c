#include "common_shared_uheaders.h"
#include "file_kprobe.skel.h"

int main()
{
	U_LOADER(file,kprobe)

cleanup:
	CLEAN_UP(file,kprobe)
}
