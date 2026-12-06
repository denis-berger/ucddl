// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#pragma once

#include "ucbor.h"

// -----------------------------------------------------------------------------
// CBOR to JSON and other text, with the names that tools/ucddl.py generates

struct ucddl_names;

enum ucddl_name_kind {
	UCDDL_N_VALUE,
	UCDDL_N_SECRET,			// printed as "***"
	UCDDL_N_ENUM,			// arg: count of values. NULL: no name, printed as a number
	UCDDL_N_DIV,			// arg: the value is divided by 10^arg
	UCDDL_N_FLOAT,			// put
};

struct ucddl_name {
	const char *name;
	const union {
		const struct ucddl_names *sub;
		const char *const        *values;		// ENUM
		void (*put)(struct ucbor_dec *d, void (*out)(void *ctx, char c), void *ctx);	// FLOAT: ucddl_text_float()
	};
	uint8_t key;			// of a map. KEYS: size of the encoded key. Choice: enum ucbor_type
	uint8_t kind;
	uint8_t arg;
};

enum ucddl_names_form {
	UCDDL_NAMES_MAP,
	UCDDL_NAMES_ARRAY,		// printed as an object
	UCDDL_NAMES_CHOICE,
	UCDDL_NAMES_LIST,		// array or map, items[0] for each value
	UCDDL_NAMES_KEYS,		// map with other keys than 0 to 255. items[n].name: the encoded keys, one after the other
	UCDDL_NAMES_ITEM,		// items[0] for the item itself: a root that is secret
	UCDDL_NAMES_TUPLE,		// array printed as an array: items[i] for item i, the last one for the following ones
};

struct ucddl_names {
	const struct ucddl_name *items;
	uint8_t                  n;
	uint8_t                  form;
};

// -----------------------------------------------------------------------------

// The shortest number that gives the same float. Not finite: null. Only for the names, so that it is not linked
// without floats.
void ucddl_text_float(struct ucbor_dec *d, void (*out)(void *ctx, char c), void *ctx);

// -----------------------------------------------------------------------------
// Each one prints the next item, also without names (NULL), without a final new line, and only links its own form.
// false: error in d, the text is not complete

// What has no name keeps its key or index as name. Byte strings, other simple values, and floats without names:
// text in hexadecimal. Tags are not printed, only their content.
bool ucddl_print_json(struct ucbor_dec *d, const struct ucddl_names *names, void (*out)(void *ctx, char c),
					  void *ctx);

// Text for people: tags as 5(x), byte strings as h'0a1b', undefined and simple(16), "***" for what is secret.
// put_float NULL: floats in hexadecimal, so that they are not linked. ucddl_text_put_float: as numbers.
typedef void (*ucddl_put_float)(struct ucbor_dec *d, uint8_t form, void (*out)(void *ctx, char c), void *ctx);

void ucddl_text_put_float(struct ucbor_dec *d, uint8_t form, void (*out)(void *ctx, char c), void *ctx);

// One line: {temp: 21.5, state: open, "a b": h'0a1b'}
bool ucddl_print_line(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					  void (*out)(void *ctx, char c), void *ctx);

// Lines, tags as !5: for reading, not always read back by a YAML parser
bool ucddl_print_yaml(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					  void (*out)(void *ctx, char c), void *ctx);

// Diagnostic notation (RFC 8949), the CBOR as it is: names, enums and div in comments
bool ucddl_print_edn(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					 void (*out)(void *ctx, char c), void *ctx);

// A line per item: its bytes in hexadecimal and what they are, the name of each field
bool ucddl_print_hex(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					 void (*out)(void *ctx, char c), void *ctx);

// -----------------------------------------------------------------------------
// Output of ucddl_print_*() and of the printers that ucddl.py --direct generates

struct ucddl_out {
	void   (*out)(void *ctx, char c);
	void    *ctx;
	bool     flat;			// on one line
	bool     fresh;			// nothing on the line yet but its indentation and dashes
	bool     space;			// YAML: a space before the next token
	uint8_t *buf;			// printers of --direct: a .cbor field is encoded there, to print its bytes
	size_t   size;
};

void ucddl_put(const struct ucddl_out *o, const char *s);
void ucddl_put_hex(const struct ucddl_out *o, const uint8_t *p, size_t len);

// Between quotes, escaped as in JSON
void ucddl_put_text(const struct ucddl_out *o, const char *s, size_t len);

// A text key of LINE or YAML: as it is if it is a word (letters, digits, _ and -, not first a digit nor -),
// else as above
void ucddl_put_word(const struct ucddl_out *o, const char *s, size_t len);

// v / 10^div. The 64-bit ones link the division of 64-bit numbers
void ucddl_put_u32(const struct ucddl_out *o, uint32_t v, uint8_t div);
void ucddl_put_i32(const struct ucddl_out *o, int32_t v, uint8_t div);
void ucddl_put_u64(const struct ucddl_out *o, uint64_t v, uint8_t div);
void ucddl_put_i64(const struct ucddl_out *o, int64_t v, uint8_t div);

// Layout of YAML, also on one line (flat) as LINE. token: before a key, a value or a tag. more: an item before this one
void ucddl_new_line(struct ucddl_out *o, size_t depth);
void ucddl_token(struct ucddl_out *o);
void ucddl_yaml_open(struct ucddl_out *o, char c, size_t n);
void ucddl_yaml_next(struct ucddl_out *o, bool more, size_t depth, bool item);
void ucddl_yaml_colon(struct ucddl_out *o);
void ucddl_yaml_key(struct ucddl_out *o, bool more, size_t depth, const char *key);		// next, the key and its colon
void ucddl_yaml_close(struct ucddl_out *o, char c);
void ucddl_yaml_tag(struct ucddl_out *o, const char *tag);
void ucddl_yaml_untag(struct ucddl_out *o);

// Layout of EDN
void ucddl_edn_next(struct ucddl_out *o, bool more, size_t depth);
void ucddl_edn_close(struct ucddl_out *o, char c, size_t n, size_t depth);

// The next item, as ucddl_print_yaml() or ucddl_print_edn() print it at this depth, without names, floats as numbers
void ucddl_print_yaml_in(struct ucbor_dec *d, struct ucddl_out *o, uint8_t depth);
void ucddl_print_edn_in(struct ucbor_dec *d, struct ucddl_out *o, uint8_t depth);

// The item at p is an array or a map, after its tags: YAML puts it on its own lines
bool ucddl_is_nested(const uint8_t *p, size_t len);

// A float of a structure, v: a double for size 8, else a float, written in the CBOR on 2, 4 or 8 bytes as the
// encoder does. ucddl_float_cbor(): its CBOR, returns its length. ucddl_put_float_hex(): its bytes in hexadecimal
// between quotes, as JSON without names, without linking the floats. ucddl_put_float_num(): as ucddl_print_*()
// with names, form UCDDL_TEXT_JSON, or with ucddl_text_put_float for the others
size_t ucddl_float_cbor(uint8_t b[9], const void *v, uint8_t size);
void   ucddl_put_float_hex(const struct ucddl_out *o, const void *v, uint8_t size);
void   ucddl_put_float_num(const struct ucddl_out *o, const void *v, uint8_t size, uint8_t form);

// -----------------------------------------------------------------------------
// The form chosen at run time, floats as numbers: links all the forms and the floats

enum ucddl_text_form {
	UCDDL_TEXT_JSON,
	UCDDL_TEXT_LINE,
	UCDDL_TEXT_YAML,
	UCDDL_TEXT_EDN,
	UCDDL_TEXT_HEX,
};

bool ucddl_text(struct ucbor_dec *d, const struct ucddl_names *names, enum ucddl_text_form form,
				void (*out)(void *ctx, char c), void *ctx);
