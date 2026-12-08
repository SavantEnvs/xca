// XCA templates: pki_temp::fload (PEM 'XCA TEMPLATE', export data, legacy binary)
// Loaded via load_temp::loadItem(), the same call the import dialog uses for this file type.
#include "xca_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
	xcafuzz::init(argc, argv);
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	return xcafuzz::run_loader<load_temp>(data, size);
}
