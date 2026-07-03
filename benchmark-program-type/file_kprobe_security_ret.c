#include "common_shared_uheaders.h"
#include "file_kprobe_security_ret.skel.h"

int main()
{
	U_LOADER(file,kprobe_security_ret)

cleanup:
	CLEAN_UP(file,kprobe_security_ret)
}
