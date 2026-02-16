#include "common_shared_uheaders.h"
#include "file_kprobe_security.skel.h"

int main()
{
	U_LOADER(file,kprobe_security)

cleanup:
	CLEAN_UP(file,kprobe_security)
}
