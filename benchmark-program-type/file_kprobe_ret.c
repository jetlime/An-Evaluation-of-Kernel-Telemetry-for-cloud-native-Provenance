#include "common_shared_uheaders.h"
#include "file_kprobe_ret.skel.h"

int main()
{
	U_LOADER(file,kprobe_ret)

cleanup:
	CLEAN_UP(file,kprobe_ret)
}
