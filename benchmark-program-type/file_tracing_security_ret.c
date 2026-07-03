#include "common_shared_uheaders.h"
#include "file_tracing_security_ret.skel.h"

int main()
{
	U_LOADER(file,tracing_security_ret)

cleanup:
	CLEAN_UP(file,tracing_security_ret)
}
