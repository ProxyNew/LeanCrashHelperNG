// The parts of the verdict (Narrate.cpp): words for what the log holds (Words.cpp), what it ties to the crash (Suspects.cpp) and
// what failed (Fault.cpp).
#pragma once
#include "Reader.h"

inline string e(const string& a_text) { return escape(a_text); }

// ---------------------------------------------------------------- Words.cpp

bool is_driver(const string& a_module);
bool is_allocator(const string& a_module);
bool in_mod(const Crash& a_crash);

struct Kind
{
	string sort, what, means;  // what finding it where an address belongs means
};
Kind kind(u64 v, const Crash& a_crash);

string named(const string& a_class);  // a class for a player: the plain phrase when there is one, with the game's own name
string typed(const RawP& a_raw);      // the class the log shows for a live value, or ""
string whole(const RawP& a_raw);      // the class of the object a live value points to or into

struct Said
{
	string text, cls;  // what is stored there, "" when nothing on the way has a name; its class or ""
	bool   list = false;
};
Said say(const PlaceP& p, const Known& a_live, const Names& a_names, const std::function<string(const Place&)>& a_root);

// ---------------------------------------------------------------- Suspects.cpp

extern const string NO_BASE;  // what an empty data.objectReference means for a player

struct Record  // a record or model under a live value
{
	string type, name, id;
	Strs   chain;  // the plugins that edit it
	string base_id;
	Strs   base_chain;
	string mesh;
	bool   brief = false;  // told on one line: its plugin is one that has the record, not always the last
	bool   deleted = false, broken = false;  // broken: a placed object whose base object is missing
};
optional<Record> record(const RawP& a_raw);
string           describe(const Record& r);

struct Reused
{
	string text;
	u64    held = 0;
};
optional<Reused>     reused(const Item& a_item, const Crash& a_crash, const Names& a_names);
string               handed(const Crash& a_crash, const Trace& a_trace, const Item& a_item);
Said                 item_words(const PlaceP& a_place, const Item& a_item, const Crash& a_crash, const Trace& a_trace);
std::vector<Suspect> suspects(const Crash& a_crash, const Trace& a_trace);

// ---------------------------------------------------------------- Fault.cpp

string fault(const Crash& a_crash, const Trace& a_trace);
