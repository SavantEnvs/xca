// xca's OID configuration files: initOIDs() -> readOIDs()/insert_new_oid() for oids.txt and
// readNIDlist() for eku.txt and dn.txt (lib/oid.cpp). xca reads them from its AppDataLocation at
// startup, so a user who drops in a received oids.txt feeds them to this parser.
//
// File-input target (`/mayhem/file_oids @@`): one process per input, because initOIDs() adds objects
// to OpenSSL's global OID table (OBJ_create), which cannot be reset in-process. The input is
// installed as oids.txt, eku.txt and dn.txt under a private scratch $XDG_DATA_HOME/de.hohnstaedt.xca
// (the directory xca's main() selects via setApplicationName), then initOIDs() runs as at startup.
#include "xca_fuzz_common.h"

#include <QDir>
#include <openssl/objects.h>
#include <cstring>

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: %s <oids-file>\n", argv[0]);
		return 2;
	}
	std::string home = xcafuzz::scratch_home();
	if (home.empty())
		return 1;
	std::string dir = home + "/data/de.hohnstaedt.xca";
	QDir().mkpath(QString::fromStdString(dir));
	for (const char *f : {"/oids.txt", "/eku.txt", "/dn.txt"}) {
		if (!xcafuzz::copy_file(argv[1], dir + f)) {
			xcafuzz::rm_tree(home);
			return 1;
		}
	}

	static int qargc = 1;
	static char name[] = "xca-fuzz";
	static char *qargv[] = {name, nullptr};
	setenv("QT_QPA_PLATFORM", "offscreen", 0);
	QCoreApplication app(qargc, qargv);
	app.setApplicationName("de.hohnstaedt.xca"); // as lib/main.cpp does
	app.setOrganizationDomain("hohnstaedt.de");
	OSSL_PROVIDER_try_load(nullptr, "legacy", 1);
	OSSL_PROVIDER_try_load(nullptr, "default", 1);
	xcaWarning::setGui(new xcafuzz::QuietWarning());
	try {
		Settings.clear();
		initOIDs();
	} catch (errorEx &) {
	}
	// Use what was read the way NewX509 does: names of the EKU / DN lists and the added OIDs.
	size_t sum = 0;
	for (int nid : extkeyuse_nid + distname_nid) {
		const char *ln = OBJ_nid2ln(nid);
		sum += ln ? strlen(ln) : 0;
	}
	for (int nid = first_additional_oid; nid < OBJ_new_nid(0); nid++) {
		const char *sn = OBJ_nid2sn(nid);
		sum += sn ? strlen(sn) : 0;
	}
	ERR_clear_error();
	xcafuzz::rm_tree(home);
	return sum == (size_t)-1;
}
