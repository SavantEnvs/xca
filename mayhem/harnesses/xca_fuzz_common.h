// Shared scaffolding (libFuzzer and file-input targets) for xca's import paths (mayhem integration).
//
// Every xca import takes a file name (load_base::loadItem / pki_multi::probeAnything are what the
// GUI's import dialog and `xca --print <file>` call), so each input is written to a private temp
// file under $TMPDIR and handed to the loader by name.
//
// State kept across inputs, on purpose: the QCoreApplication, the OpenSSL providers, the OID tables
// built once by initOIDs() (read-only afterwards) and the cleared Settings. Per input we reset the
// OpenSSL error queue and the password-prompt state, so an input's result depends only on itself.
#pragma once

#include <QCoreApplication>
#include <QString>
#include <QByteArray>
#include <QDir>
#include <QFile>

#include <openssl/err.h>
#include <openssl/provider.h>

#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <unistd.h>
#include <string>
#include <vector>

#include "lib/BioByteArray.h"
#include "lib/PwDialogCore.h"
#include "lib/XcaWarningCore.h"
#include "lib/exception.h"
#include "lib/load_obj.h"
#include "lib/oid.h"
#include "lib/pki_base.h"
#include "lib/pki_multi.h"
#include "lib/settings.h"

// Normally defined in lib/main.cpp (the xca executable), which the fuzzers do not link.
char segv_data[1024];

namespace xcafuzz {

// Non-interactive warning sink: xcaWarningCore would print to the console and, for yes/no
// questions, read stdin. Answer "no" to every question, like a user declining.
class QuietWarning : public xcaWarning_i {
  public:
	void information(const QString &) override {}
	void warning(const QString &) override {}
	void warningv3(const QString &, const extList &) override {}
	bool yesno(const QString &) override { return false; }
	bool okcancel(const QString &) override { return false; }
	void sqlerror(QSqlError) override {}
	void error(const QString &) override {}
};

// Password prompt: the first request of an input gets the fixed password "pass" (the seeds'
// password), every later one is cancelled, so a wrong password ends instead of re-prompting.
class FixedPassword : public PwDialogUI_i {
  public:
	int calls = 0;
	enum open_result execute(pass_info *, Passwd *passwd, bool, bool) override {
		if (calls++ > 0)
			return pw_cancel;
		passwd->clear();
		passwd->append("pass");
		return pw_ok;
	}
};

static FixedPassword *pw;
static char tmpl_dir[4096];

static void init(int *argc, char ***argv) {
	static int qargc = 1;
	static char name[] = "xca-fuzz";
	static char *qargv[] = {name, nullptr};
	(void)argc; (void)argv;
	setenv("QT_QPA_PLATFORM", "offscreen", 0);
	new QCoreApplication(qargc, qargv);
	OSSL_PROVIDER_try_load(nullptr, "legacy", 1);
	OSSL_PROVIDER_try_load(nullptr, "default", 1);
	xcaWarning::setGui(new QuietWarning());
	pw = new FixedPassword();
	PwDialogCore::setGui(pw);
	try {
		Settings.clear();
		initOIDs();
	} catch (errorEx &) {
	}
	const char *t = getenv("TMPDIR");
	snprintf(tmpl_dir, sizeof(tmpl_dir), "%s", (t && *t) ? t : "/tmp");
	ERR_clear_error();
}

// Write the input to a fresh temp file; returns its path or an empty string.
static QString write_input(const uint8_t *data, size_t size, char *path, size_t pathlen) {
	snprintf(path, pathlen, "%s/xcafuzz-XXXXXX", tmpl_dir);
	int fd = mkstemp(path);
	if (fd < 0)
		return QString();
	size_t off = 0;
	while (off < size) {
		ssize_t n = write(fd, data + off, size - off);
		if (n <= 0)
			break;
		off += n;
	}
	close(fd);
	return QString::fromLocal8Bit(path);
}

// The three renderings `xca --print`, `--text` and `--pem` produce.
static void print_all(const pki_base *p) {
	if (!p)
		return;
	for (auto opt : {pki_base::print_openssl_txt, pki_base::print_pem, pki_base::print_coloured}) {
		BioByteArray b;
		try {
			p->print(b, opt);
		} catch (errorEx &) {
		}
	}
	ERR_clear_error();
}

static void begin_input() {
	ERR_clear_error();
	PwDialogCore::cmdline_passwd.cleanse();
	pw->calls = 0;
}

// Run one loader (load_key, load_temp, ...) on a file, the way the import dialog does.
template <class Loader>
static int run_loader_file(const QString &fname) {
	begin_input();
	Loader lb;
	pki_base *item = nullptr;
	try {
		item = lb.loadItem(fname);
		print_all(item);
	} catch (errorEx &) {
	} catch (enum open_result) {
	}
	// pki_multi-style containers own their children; plain items are deleted directly.
	delete item;
	ERR_clear_error();
	return 0;
}

// libFuzzer form: the input goes to a temp file first.
template <class Loader>
static int run_loader(const uint8_t *data, size_t size) {
	char path[4200];
	QString fname = write_input(data, size, path, sizeof(path));
	if (fname.isEmpty())
		return 0;
	run_loader_file<Loader>(fname);
	unlink(path);
	return 0;
}

// File-input targets: a private scratch $HOME / XDG tree under $TMPDIR, so whatever xca reads from
// or writes to its user directories (oids.txt, settings, the default-database pointer) belongs to
// this one process and input. Returns the scratch dir; rm_tree() removes it again.
static std::string scratch_home() {
	const char *t = getenv("TMPDIR");
	std::string tmpl = std::string((t && *t) ? t : "/tmp") + "/xcahome-XXXXXX";
	std::vector<char> buf(tmpl.begin(), tmpl.end());
	buf.push_back('\0');
	if (!mkdtemp(buf.data()))
		return std::string();
	std::string d(buf.data());
	setenv("HOME", d.c_str(), 1);
	setenv("XDG_DATA_HOME", (d + "/data").c_str(), 1);
	setenv("XDG_CONFIG_HOME", (d + "/config").c_str(), 1);
	setenv("XDG_CACHE_HOME", (d + "/cache").c_str(), 1);
	setenv("XDG_DATA_DIRS", (d + "/sysdata").c_str(), 1);
	setenv("XDG_CONFIG_DIRS", (d + "/sysconfig").c_str(), 1);
	return d;
}

static void rm_tree(const std::string &d) {
	if (!d.empty())
		QDir(QString::fromStdString(d)).removeRecursively();
}

static bool copy_file(const char *from, const std::string &to) {
	QFile::remove(QString::fromStdString(to));
	QString t = QString::fromStdString(to);
	if (!QFile::copy(QString::fromLocal8Bit(from), t))
		return false;
	// The copy keeps the source's mode; the input may be read-only, but the target file must not be.
	return QFile::setPermissions(t, QFile::ReadOwner | QFile::WriteOwner);
}

} // namespace xcafuzz
