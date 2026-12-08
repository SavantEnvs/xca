// PKCS#12 bundles: pki_pkcs12 constructor (d2i_PKCS12_bio, PKCS12_parse, key + cert + CA chain).
// Loaded via load_pkcs12::loadItem(), the same call the import dialog uses for this file type.
//
// File-input target (`/mayhem/file_pkcs12 @@`): one process per input. It is not a libFuzzer
// target because libFuzzer always executes the empty input first, and an empty file crashes
// upstream (lib/pki_pkcs12.cpp:54, PKCS12_get0_mac(NULL) after d2i_PKCS12_bio fails without an
// OpenSSL error), which would end every session before any real input. As a file-input target every
// input, the empty one included, reaches the loader unfiltered and a crash is recorded as a defect.
#include "xca_fuzz_common.h"

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: %s <pkcs12-file>\n", argv[0]);
		return 2;
	}
	xcafuzz::init(&argc, &argv);
	return xcafuzz::run_loader_file<load_pkcs12>(QString::fromLocal8Bit(argv[1]));
}
