// xca databases (.xdb, SQLite): Database.open() -> database_model (schema check/upgrade, settings,
// password hash) and the db_key / db_x509req / db_x509 / db_crl / db_temp models, whose
// loadContainer()/restoreSql() base64-decode and d2i every stored key, request, certificate, CRL
// and template. This is what `xca --database <file.xdb> --list-items --print` and the GUI's
// "Open database" run on a database file someone sent.
//
// File-input target (`/mayhem/file_database @@`): one process per input, so the global Database,
// Store and Settings start clean every time. The input is copied to a private scratch dir first,
// because SQLite writes next to the file it opens (journal, schema upgrade) and xca records the last
// database in its user directory, which scratch_home() points at the same scratch tree. As the
// console mode does (lib/cmdline.cpp), the database is opened without asking for its password.
#include "xca_fuzz_common.h"

#include "lib/database_model.h"
#include "lib/pki_lookup.h"

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: %s <file.xdb>\n", argv[0]);
		return 2;
	}
	std::string home = xcafuzz::scratch_home();
	if (home.empty())
		return 1;
	std::string db = home + "/input.xdb";
	if (!xcafuzz::copy_file(argv[1], db)) {
		xcafuzz::rm_tree(home);
		return 1;
	}
	xcafuzz::init(&argc, &argv);
	xcafuzz::begin_input();
	database_model::open_without_password = true; // as read_cmdline() does in console mode
	try {
		Database.open(QString::fromStdString(db), Passwd());
		for (pki_base *pki : Store.getAll<pki_base>())
			xcafuzz::print_all(pki);
	} catch (errorEx &) {
	} catch (enum open_result) {
	}
	Database.close();
	ERR_clear_error();
	xcafuzz::rm_tree(home);
	return 0;
}
