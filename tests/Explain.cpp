// The reader on the command line, for the tests: Explain.exe <folder with the .data files> <crash log> [page] prints the explanation.
// With a text file of "<log><tab><page><tab><answer file>" lines in place of the log it explains all of them.
#include "Reader.h"

#include <cstdio>

static string explained(const File& a_data, const File& a_log, const File& a_page)
{
	try {
		return join(explain_file(a_log, a_page, a_data), "\n") + "\n";
	} catch (const std::exception& error) {
		return string("FAIL ") + error.what() + "\n";
	}
}

int wmain(int a_count, wchar_t** a_args)
{
	if (a_count < 3) {
		puts("Explain.exe <folder with the .data files> <crash log | list.tsv> [page]");
		return 2;
	}
	const File log = a_args[2];
	if (log.extension() != ".tsv") {
		const auto said = explained(a_args[1], log, a_count > 3 ? File(a_args[3]) : File());
		fwrite(said.data(), 1, said.size(), stdout);
		return said.starts_with("FAIL ");
	}
	for (const auto& line : lines(log_text(log))) {
		const auto p = split(line, "\t");
		const auto path = [&](size_t i) { return File(std::u8string(p.at(i).begin(), p.at(i).end())); };
		write_file(path(2), explained(a_args[1], path(0), path(1)));
	}
	return 0;
}
