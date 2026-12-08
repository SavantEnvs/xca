// Generic import: pki_multi::probeAnything(), what `xca --print --text --pem <file>` and the
// GUI's "Import" run on every file. Tries PEM bundles, certs, CSRs, CRLs, PKCS#7, PKCS#12,
// keys and templates in turn, then prints every recovered item.
#include "xca_fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
	xcafuzz::init(argc, argv);
	return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char path[4200];
	QString fname = xcafuzz::write_input(data, size, path, sizeof(path));
	if (fname.isEmpty())
		return 0;
	xcafuzz::begin_input();
	pki_multi m;
	try {
		m.probeAnything(fname);
		for (pki_base *p : m.get())
			xcafuzz::print_all(p);
	} catch (errorEx &) {
	} catch (enum open_result) {
	}
	unlink(path);
	ERR_clear_error();
	return 0;
}
