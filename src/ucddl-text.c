// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <string.h>

#include "ucddl-text.h"

// -----------------------------------------------------------------------------

#define DEPTH_MAX	16
#define HEX_COLUMN	32			// of the comments of HEX
#define HEX_LINE	16			// bytes of a string on a line

struct text;

// What differs between the forms. Each ucddl_print_*() has its own table, so that only the functions of the forms
// that are called are linked. next, colon, tag and untag can be NULL: nothing to print.
struct form {
	uint8_t     form;			// enum ucddl_text_form, for put_float
	bool        flat;			// all on one line
	bool        object;		// an array with names is printed as an object
	const char *secret;

	// NULL: never on one line, else EDN, YAML: on one line if none of its n items is an array or a map, and n <= max
	bool (*is_short)(const struct text *j, size_t n, size_t max, uint8_t depth);

	// Maps and arrays. what: "map" or "array". item: of an array without names
	void (*open)(struct text *j, char c, const char *what, const uint8_t *start, size_t n, uint8_t depth);
	void (*next)(struct text *j, size_t i, uint8_t depth, bool item);
	void (*colon)(struct text *j);
	void (*close)(struct text *j, char c, const uint8_t *start, size_t n, uint8_t depth);
	void (*key)(struct text *j, const struct ucddl_name *name, uint8_t depth);
	// Item i of an array with names
	void (*field)(struct text *j, const struct ucddl_name *name, size_t i);

	// Values: the item at j->start, its name j->name. start: of the tag. end: of its head. text: false for a
	// byte string
	void (*tag)(struct text *j, const uint8_t *start, uint64_t tag);
	void (*untag)(struct text *j, size_t tags);
	void (*head)(struct text *j, const uint8_t *end);
	void (*number)(struct text *j, bool neg, uint64_t v);
	void (*string)(struct text *j, const uint8_t *p, size_t len, bool text);
	void (*simple)(struct text *j);
	void (*real)(struct text *j);
};

struct text {
	struct ucddl_out         o;			// flat: also keys that are not numbers or text
	struct ucbor_dec        *d;
	const struct form       *f;
	ucddl_put_float          put_float;
	const uint8_t           *start;		// of the value, after its tags
	const struct ucddl_name *name;		// of the value
	const char              *label;		// HEX: name for the comment of the next line
	size_t                   tags;		// HEX: tags around the item, each one indents
	uint8_t                  depth;		// of the value
};

// -----------------------------------------------------------------------------
// Output

void ucddl_put(const struct ucddl_out *o, const char *s)
{
	while (*s != 0)
		o->out(o->ctx, *s++);
}

void ucddl_put_hex(const struct ucddl_out *o, const uint8_t *p, size_t len)
{
	static const char hex[] = "0123456789abcdef";

	for (; len > 0; len--, p++) {
		o->out(o->ctx, hex[*p >> 4]);
		o->out(o->ctx, hex[*p & 15]);
	}
}

void ucddl_put_text(const struct ucddl_out *o, const char *s, size_t len)
{
	o->out(o->ctx, '"');

	for (; len > 0; len--, s++) {
		uint8_t c = *s;

		if (c < 0x20) {
			ucddl_put(o, "\\u00");
			ucddl_put_hex(o, &c, 1);
			continue;
		}

		if (c == '"' || c == '\\')
			o->out(o->ctx, '\\');

		o->out(o->ctx, c);
	}

	o->out(o->ctx, '"');
}

// The same for both sizes: the 32-bit one does not link the division of 64-bit numbers. div: 19 at most, checked
// by ucddl.py
void ucddl_put_u32(const struct ucddl_out *o, uint32_t v, uint8_t div)
{
	char    b[24];
	uint8_t n = 0;

	// Zeros at the end of the decimals
	while (div > 0 && v % 10 == 0) {
		v /= 10;
		div--;
	}

	do {
		b[n++] = '0' + v % 10;
		v /= 10;
		if (n == div)
			b[n++] = '.';
	} while (v > 0 || n <= div || b[n - 1] == '.');

	while (n > 0)
		o->out(o->ctx, b[--n]);
}

void ucddl_put_u64(const struct ucddl_out *o, uint64_t v, uint8_t div)
{
	char    b[32];
	uint8_t n = 0;

	while (div > 0 && v % 10 == 0) {
		v /= 10;
		div--;
	}

	do {
		b[n++] = '0' + v % 10;
		v /= 10;
		if (n == div)
			b[n++] = '.';
	} while (v > 0 || n <= div || b[n - 1] == '.');

	while (n > 0)
		o->out(o->ctx, b[--n]);
}

void ucddl_put_i32(const struct ucddl_out *o, int32_t v, uint8_t div)
{
	if (v < 0)
		o->out(o->ctx, '-');
	ucddl_put_u32(o, v < 0 ? -(uint32_t)v : (uint32_t)v, div);
}

void ucddl_put_i64(const struct ucddl_out *o, int64_t v, uint8_t div)
{
	if (v < 0)
		o->out(o->ctx, '-');
	ucddl_put_u64(o, v < 0 ? -(uint64_t)v : (uint64_t)v, div);
}

size_t ucddl_float_cbor(uint8_t b[9], const void *v, uint8_t size)
{
	struct ucbor_enc e;
	float            f;
	double           d;

	// Copied, not converted: a signaling NaN stays one
	ucbor_enc_init(&e, b, 9);
	if (size == 8) {
		memcpy(&d, v, sizeof(d));
		ucbor_enc_f64(&e, d);
	} else {
		memcpy(&f, v, sizeof(f));
		if (size != 2 || !ucbor_enc_f16(&e, f))
			ucbor_enc_f32(&e, f);
	}

	return e.len;
}

void ucddl_put_float_hex(const struct ucddl_out *o, const void *v, uint8_t size)
{
	uint8_t b[9];
	size_t  len = ucddl_float_cbor(b, v, size);

	o->out(o->ctx, '"');
	ucddl_put_hex(o, b, len);
	o->out(o->ctx, '"');
}

// -----------------------------------------------------------------------------
// Output of a struct text

static void put(const struct text *j, const char *s)
{
	ucddl_put(&j->o, s);
}

static void put_hex(const struct text *j, const uint8_t *p, size_t len)
{
	ucddl_put_hex(&j->o, p, len);
}

static void put_text(const struct text *j, const char *s, size_t len)
{
	ucddl_put_text(&j->o, s, len);
}

static void put_dec(const struct text *j, uint64_t v, uint8_t div)
{
	ucddl_put_u64(&j->o, v, div);
}

static void put_num(const struct text *j, bool neg, uint64_t v, uint8_t div)
{
	if (neg)
		j->o.out(j->o.ctx, '-');
	put_dec(j, v, div);
}

static void indent(const struct text *j, size_t n)
{
	while (n-- > 0)
		j->o.out(j->o.ctx, ' ');
}

// What JSON cannot have, and floats without put_float: in hexadecimal
static void put_raw(struct text *j)
{
	const uint8_t *p = j->d->p;

	ucbor_dec_skip(j->d);

	j->o.out(j->o.ctx, '"');
	put_hex(j, p, j->d->p - p);
	j->o.out(j->o.ctx, '"');
}

// JSON: name of a member, that of the name or the number
static void put_name(const struct text *j, const struct ucddl_name *name, uint64_t v)
{
	j->o.out(j->o.ctx, '"');
	if (name != NULL)
		put(j, name->name);
	else
		put_dec(j, v, 0);
	j->o.out(j->o.ctx, '"');
}

// -----------------------------------------------------------------------------
// Layout

void ucddl_new_line(struct ucddl_out *o, size_t depth)
{
	o->out(o->ctx, '\n');
	for (depth *= 2; depth > 0; depth--)
		o->out(o->ctx, ' ');
	o->fresh = true;
	o->space = false;
}

static void new_line(struct text *j, size_t depth)
{
	ucddl_new_line(&j->o, depth);
}

void ucddl_token(struct ucddl_out *o)
{
	if (o->space)
		o->out(o->ctx, ' ');
	o->space = false;
	o->fresh = false;
}

static void token(struct text *j)
{
	ucddl_token(&j->o);
}

// HEX: a line with the bytes from p to end, and the start of its comment
static void hex_line(struct text *j, const uint8_t *p, const uint8_t *end, size_t depth)
{
	size_t col = 2 * (depth + j->tags) + 2 * (size_t)(end - p);

	if (!j->o.fresh)
		j->o.out(j->o.ctx, '\n');
	j->o.fresh = false;

	indent(j, 2 * (depth + j->tags));
	put_hex(j, p, end - p);

	do
		j->o.out(j->o.ctx, ' ');
	while (++col < HEX_COLUMN);

	put(j, "# ");
	if (j->label != NULL) {
		put(j, j->label);
		put(j, ": ");
		j->label = NULL;
	}
}

// HEX: content of a string, under its head
static void hex_content(struct text *j, const uint8_t *p, size_t len, size_t depth)
{
	for (size_t i = 0; i < len; i += HEX_LINE) {
		new_line(j, depth + 1 + j->tags);
		put_hex(j, p + i, len - i < HEX_LINE ? len - i : HEX_LINE);
	}

	j->o.fresh = false;
}

// EDN, YAML: not at the root
static bool is_short(const struct text *j, size_t n, size_t max, uint8_t depth)
{
	struct ucbor_dec peek = *j->d;

	if (depth == 0 || n > max)
		return false;

	for (; n > 0 && ucbor_dec_ok(&peek); n--) {
		while (ucbor_dec_type(&peek) == UCBOR_TAG)
			ucbor_dec_tag(&peek);

		enum ucbor_type type = ucbor_dec_type(&peek);

		if (type == UCBOR_ARRAY || type == UCBOR_MAP)
			return false;
		ucbor_dec_skip(&peek);
	}

	return ucbor_dec_ok(&peek);
}

// -----------------------------------------------------------------------------
// Names and keys

static const struct ucddl_name *name_by_key(const struct ucddl_names *names, uint64_t key)
{
	for (uint8_t i = 0; i < names->n; i++) {
		if (names->items[i].key == key)
			return &names->items[i];
	}

	return NULL;
}

// The next item is the key
static const struct ucddl_name *name_by_item(const struct ucddl_names *names, const struct ucbor_dec *d)
{
	const char *key = names->items[names->n].name;

	for (uint8_t i = 0; i < names->n; i++) {
		if (ucbor_dec_same(d, key, names->items[i].key))
			return &names->items[i];
		key += names->items[i].key;
	}

	return NULL;
}

// The next item is the text s
static bool is_text(const struct ucbor_dec *d, const char *s)
{
	struct ucbor_dec peek = *d;
	size_t           len;
	const char      *t = ucbor_dec_tstr(&peek, &len);

	if (!ucbor_dec_ok(&peek))
		return false;

	while (len > 0 && *s != 0 && *s == *t) {
		s++;
		t++;
		len--;
	}

	return len == 0 && *s == 0;
}

// LINE, YAML: a text key that needs no quotes
static bool is_word_text(const char *s, size_t len)
{
	if (len == 0 || *s == '-' || (*s >= '0' && *s <= '9'))
		return false;

	for (; len > 0; len--, s++) {
		char c = *s | 0x20;

		if (*s != '_' && *s != '-' && !(*s >= '0' && *s <= '9') && !(c >= 'a' && c <= 'z'))
			return false;
	}

	return true;
}

static bool is_word(const struct ucbor_dec *d)
{
	struct ucbor_dec peek = *d;
	size_t           len;
	const char      *s = ucbor_dec_tstr(&peek, &len);

	return ucbor_dec_ok(&peek) && is_word_text(s, len);
}

void ucddl_put_word(const struct ucddl_out *o, const char *s, size_t len)
{
	if (!is_word_text(s, len)) {
		ucddl_put_text(o, s, len);
		return;
	}

	while (len-- > 0)
		o->out(o->ctx, *s++);
}

// -----------------------------------------------------------------------------
// Shared by the forms

static void put_item(struct text *j, const struct ucddl_name *name, const struct ucddl_names *names, uint8_t depth);

// A key that is not a number or a word: as a value, on one line
static void put_flat(struct text *j, uint8_t depth)
{
	bool flat = j->o.flat;

	j->o.flat = true;
	put_item(j, NULL, NULL, depth);
	j->o.flat = flat;
}

static const char *enum_of(const struct ucddl_name *name, bool neg, uint64_t v)
{
	return name != NULL && name->kind == UCDDL_N_ENUM && !neg && v < name->arg ? name->values[v] : NULL;
}

static uint8_t div_of(const struct ucddl_name *name)
{
	return name != NULL && name->kind == UCDDL_N_DIV ? name->arg : 0;
}

// EDN, HEX: what a value means, after it
static void meaning(struct text *j, bool neg, uint64_t v, const char *open, const char *close)
{
	const char *e   = enum_of(j->name, neg, v);
	uint8_t     div = div_of(j->name);

	if (e == NULL && div == 0)
		return;

	put(j, open);
	if (e != NULL)
		put(j, e);
	else
		put_num(j, neg, v, div);
	put(j, close);
}

static void open_text(struct text *j, char c, const char *what, const uint8_t *start, size_t n, uint8_t depth)
{
	token(j);
	j->o.out(j->o.ctx, c);
}

static void next_flat(struct text *j, size_t i, uint8_t depth, bool item)
{
	if (i > 0)
		put(j, ", ");
}

static void colon_text(struct text *j)
{
	put(j, ": ");
}

static void close_text(struct text *j, char c, const uint8_t *start, size_t n, uint8_t depth)
{
	j->o.out(j->o.ctx, c);
}

// LINE, YAML
static void key_word(struct text *j, const struct ucddl_name *name, uint8_t depth)
{
	if (name != NULL) {
		token(j);
		ucbor_dec_skip(j->d);
		put(j, name->name);
	} else if (is_word(j->d)) {
		size_t      len;
		const char *s;

		token(j);
		s = ucbor_dec_tstr(j->d, &len);
		while (len-- > 0)
			j->o.out(j->o.ctx, *s++);
	} else {
		put_flat(j, depth);
	}
}

// LINE, YAML
static void field_object(struct text *j, const struct ucddl_name *name, size_t i)
{
	token(j);
	if (name != NULL)
		put(j, name->name);
	else
		put_dec(j, i, 0);
}

static void tag_text(struct text *j, const uint8_t *start, uint64_t tag)
{
	token(j);
	put_dec(j, tag, 0);
	j->o.out(j->o.ctx, '(');
}

static void untag_text(struct text *j, size_t tags)
{
	for (; tags > 0; tags--)
		j->o.out(j->o.ctx, ')');
}

static void head_token(struct text *j, const uint8_t *end)
{
	token(j);
}

// LINE, YAML
static void number_text(struct text *j, bool neg, uint64_t v)
{
	const char *e = enum_of(j->name, neg, v);

	token(j);
	if (e != NULL)
		put(j, e);
	else
		put_num(j, neg, v, div_of(j->name));
}

static void string_text(struct text *j, const uint8_t *p, size_t len, bool text)
{
	token(j);
	if (text) {
		put_text(j, (const char *)p, len);
	} else {
		put(j, "h'");
		put_hex(j, p, len);
		j->o.out(j->o.ctx, '\'');
	}
}

static void simple_text(struct text *j)
{
	uint64_t v = ucbor_dec_get(j->d, UCBOR_SIMPLE);

	j->f->head(j, j->d->p);

	if (v == 23) {
		put(j, "undefined");
	} else {
		put(j, "simple(");
		put_dec(j, v, 0);
		j->o.out(j->o.ctx, ')');
	}
}

static void real_text(struct text *j)
{
	token(j);
	if (j->put_float == NULL)
		put_raw(j);
	else
		j->put_float(j->d, j->f->form, j->o.out, j->o.ctx);
}

// -----------------------------------------------------------------------------
// Walk of the items, the same for all the forms

static void put_value(struct text *j, const struct ucddl_name *name, uint8_t depth)
{
	bool sub = name != NULL && name->kind == UCDDL_N_VALUE;

	put_item(j, name, sub ? name->sub : NULL, depth + 1);
}

// Key of a map. Its name, or NULL
static const struct ucddl_name *put_key(struct text *j, const struct ucddl_names *names, uint8_t depth)
{
	const struct ucddl_name *name = NULL;

	if (names != NULL && names->form == UCDDL_NAMES_KEYS) {
		name = name_by_item(names, j->d);
	} else if (names != NULL && names->form == UCDDL_NAMES_MAP && ucbor_dec_type(j->d) == UCBOR_UINT) {
		struct ucbor_dec peek = *j->d;

		name = name_by_key(names, ucbor_dec_u64(&peek));
	}

	j->f->key(j, name, depth);

	return names != NULL && names->form == UCDDL_NAMES_LIST ? &names->items[0] : name;
}

static void put_map(struct text *j, const struct ucddl_names *names, const uint8_t *start, uint8_t depth)
{
	const struct form *f    = j->f;
	size_t             n    = ucbor_dec_map(j->d);
	bool               flat = j->o.flat;

	j->o.flat = flat || (f->is_short != NULL && f->is_short(j, 2 * n, 2 * 4, depth));		// 4 members at most

	f->open(j, '{', "map", start, n, depth);

	for (size_t i = 0; i < n && ucbor_dec_ok(j->d); i++) {
		if (f->next != NULL)
			f->next(j, i, depth, false);

		const struct ucddl_name *name = put_key(j, names, depth + 1);

		if (f->colon != NULL)
			f->colon(j);
		put_value(j, name, depth);
	}

	ucbor_dec_close(j->d);
	f->close(j, '}', start, n, depth);
	j->o.flat = flat;
}

static void put_array(struct text *j, const struct ucddl_names *names, const uint8_t *start, uint8_t depth)
{
	const struct form *f      = j->f;
	size_t             n      = ucbor_dec_array(j->d);
	bool               named  = names != NULL && names->form == UCDDL_NAMES_ARRAY;
	bool               object = named && f->object;
	bool               flat   = j->o.flat;

	j->o.flat = flat || (f->is_short != NULL && f->is_short(j, n, object ? 4 : SIZE_MAX, depth));

	f->open(j, object ? '{' : '[', "array", start, n, depth);

	for (size_t i = 0; i < n && ucbor_dec_ok(j->d); i++) {
		const struct ucddl_name *name = NULL;

		if (f->next != NULL)
			f->next(j, i, depth, !named);

		if (named) {
			name = i < names->n ? &names->items[i] : NULL;
			f->field(j, name, i);
			if (object)
				f->colon(j);
		} else if (names != NULL && names->form == UCDDL_NAMES_LIST) {
			name = &names->items[0];
		} else if (names != NULL && names->form == UCDDL_NAMES_TUPLE) {
			name = &names->items[i < names->n ? i : names->n - 1U];
		}

		put_value(j, name, depth);
	}

	ucbor_dec_close(j->d);
	f->close(j, object ? '}' : ']', start, n, depth);
	j->o.flat = flat;
}

static void put_item(struct text *j, const struct ucddl_name *name, const struct ucddl_names *names, uint8_t depth)
{
	const struct form *f    = j->f;
	enum ucbor_type    type = ucbor_dec_type(j->d);
	size_t             tags = 0;
	size_t             len;

	if (depth > DEPTH_MAX) {
		ucbor_dec_fail(j->d);
		return;
	}

	if (names != NULL && names->form == UCDDL_NAMES_ITEM) {
		name  = &names->items[0];
		names = NULL;
	}

	for (;;) {
		if (names != NULL && names->form == UCDDL_NAMES_CHOICE) {
			const struct ucddl_name *found = name_by_key(names, type);

			// No row for the tag: the choice is inside it
			if (found != NULL || type != UCBOR_TAG) {
				name  = found;
				names = name != NULL && name->kind == UCDDL_N_VALUE ? name->sub : NULL;
			}
		}

		// Only the content of a tag
		if (type != UCBOR_TAG || (name != NULL && name->kind == UCDDL_N_SECRET))
			break;

		const uint8_t *at  = j->d->p;
		uint64_t       tag = ucbor_dec_tag(j->d);

		j->depth = depth;
		if (f->tag != NULL)
			f->tag(j, at, tag);
		tags++;
		type = ucbor_dec_type(j->d);
	}

	const uint8_t *start = j->d->p;

	j->start = start;
	j->name  = name;
	j->depth = depth;

	if (name != NULL && name->kind == UCDDL_N_SECRET) {
		f->head(j, start);
		ucbor_dec_skip(j->d);
		put(j, f->secret);
		return;
	}

	switch (type) {
	case UCBOR_UINT:
	case UCBOR_NINT: {
		bool neg = type == UCBOR_NINT;

		// int64_t is enough: the rest is an error
		uint64_t v = neg ? -(uint64_t)ucbor_dec_i64(j->d, INT64_MIN, -1) : ucbor_dec_u64(j->d);

		f->number(j, neg, v);
		break;
	}

	case UCBOR_BSTR: {
		const uint8_t *p = ucbor_dec_bstr(j->d, &len);

		f->string(j, p, len, false);
		break;
	}

	case UCBOR_TSTR: {
		const char *s = ucbor_dec_tstr(j->d, &len);

		f->string(j, (const uint8_t *)s, len, true);
		break;
	}

	case UCBOR_ARRAY:
		put_array(j, names, start, depth);
		break;

	case UCBOR_MAP:
		put_map(j, names, start, depth);
		break;

	case UCBOR_BOOL:
	case UCBOR_NULL: {
		const char *s = "null";

		if (type == UCBOR_NULL)
			ucbor_dec_null(j->d);
		else
			s = ucbor_dec_bool(j->d) ? "true" : "false";

		f->head(j, j->d->p);
		put(j, s);
		break;
	}

	case UCBOR_FLOAT:
		f->real(j);
		break;

	case UCBOR_END:
	case UCBOR_ERR:
		ucbor_dec_fail(j->d);
		break;

	default:
		f->simple(j);
		break;
	}

	if (tags > 0 && f->untag != NULL)
		f->untag(j, tags);
}

static bool print(struct ucbor_dec *d, const struct ucddl_names *names, const struct form *f, ucddl_put_float put_float,
				  void (*out)(void *ctx, char c), void *ctx)
{
	struct text j = {
		.o         = {
			.out   = out,
			.ctx   = ctx,
			.flat  = f->flat,
			.fresh = true,
		},
		.d         = d,
		.f         = f,
		.put_float = put_float,
	};

	put_item(&j, NULL, names, 0);

	return ucbor_dec_ok(d);
}

// -----------------------------------------------------------------------------
// JSON

static void next_json(struct text *j, size_t i, uint8_t depth, bool item)
{
	if (i > 0)
		j->o.out(j->o.ctx, ',');
}

static void colon_json(struct text *j)
{
	j->o.out(j->o.ctx, ':');
}

static void key_json(struct text *j, const struct ucddl_name *name, uint8_t depth)
{
	enum ucbor_type type = ucbor_dec_type(j->d);

	if (name != NULL) {
		ucbor_dec_skip(j->d);
		put_name(j, name, 0);
	} else if (type == UCBOR_UINT) {
		put_name(j, NULL, ucbor_dec_u64(j->d));
	} else if (type == UCBOR_NINT) {
		j->o.out(j->o.ctx, '"');
		put_num(j, true, -(uint64_t)ucbor_dec_i64(j->d, INT64_MIN, -1), 0);
		j->o.out(j->o.ctx, '"');
	} else if (type == UCBOR_TSTR) {
		size_t      len;
		const char *s = ucbor_dec_tstr(j->d, &len);

		put_text(j, s, len);
	} else {
		put_raw(j);
	}
}

static void field_json(struct text *j, const struct ucddl_name *name, size_t i)
{
	put_name(j, name, i);
}

static void number_json(struct text *j, bool neg, uint64_t v)
{
	const char *e = enum_of(j->name, neg, v);

	if (e != NULL) {
		j->o.out(j->o.ctx, '"');
		put(j, e);
		j->o.out(j->o.ctx, '"');
	} else {
		put_num(j, neg, v, div_of(j->name));
	}
}

static void string_json(struct text *j, const uint8_t *p, size_t len, bool text)
{
	if (text) {
		put_text(j, (const char *)p, len);
	} else {
		j->o.out(j->o.ctx, '"');
		put_hex(j, p, len);
		j->o.out(j->o.ctx, '"');
	}
}

static void real_json(struct text *j)
{
	if (j->name != NULL && j->name->kind == UCDDL_N_FLOAT)
		j->name->put(j->d, j->o.out, j->o.ctx);
	else
		put_raw(j);
}

bool ucddl_print_json(struct ucbor_dec *d, const struct ucddl_names *names, void (*out)(void *ctx, char c), void *ctx)
{
	static const struct form f = {
		.form   = UCDDL_TEXT_JSON,
		.flat   = true,
		.object = true,
		.secret = "\"***\"",
		.open   = open_text,
		.next   = next_json,
		.colon  = colon_json,
		.close  = close_text,
		.key    = key_json,
		.field  = field_json,
		.head   = head_token,
		.number = number_json,
		.string = string_json,
		.simple = put_raw,
		.real   = real_json,
	};

	return print(d, names, &f, NULL, out, ctx);
}

// -----------------------------------------------------------------------------
// LINE

bool ucddl_print_line(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					  void (*out)(void *ctx, char c), void *ctx)
{
	static const struct form f = {
		.form   = UCDDL_TEXT_LINE,
		.flat   = true,
		.object = true,
		.secret = "\"***\"",
		.open   = open_text,
		.next   = next_flat,
		.colon  = colon_text,
		.close  = close_text,
		.key    = key_word,
		.field  = field_object,
		.tag    = tag_text,
		.untag  = untag_text,
		.head   = head_token,
		.number = number_text,
		.string = string_text,
		.simple = simple_text,
		.real   = real_text,
	};

	return print(d, names, &f, put_float, out, ctx);
}

// -----------------------------------------------------------------------------
// YAML: what is short is on one line, as LINE

void ucddl_yaml_open(struct ucddl_out *o, char c, size_t n)
{
	if (o->flat) {
		ucddl_token(o);
		o->out(o->ctx, c);
	} else if (n == 0) {
		ucddl_token(o);
		o->out(o->ctx, c);
		o->out(o->ctx, c + 2);		// } or ]
	}
}

void ucddl_yaml_next(struct ucddl_out *o, bool more, size_t depth, bool item)
{
	if (o->flat) {
		if (more)
			ucddl_put(o, ", ");
		return;
	}

	if (more || !o->fresh)
		ucddl_new_line(o, depth);
	if (item)
		ucddl_put(o, "- ");
}

void ucddl_yaml_colon(struct ucddl_out *o)
{
	if (o->flat) {
		ucddl_put(o, ": ");
	} else {
		o->out(o->ctx, ':');
		o->space = true;
	}
}

void ucddl_yaml_key(struct ucddl_out *o, bool more, size_t depth, const char *key)
{
	ucddl_yaml_next(o, more, depth, false);
	ucddl_token(o);
	ucddl_put(o, key);
	ucddl_yaml_colon(o);
}

void ucddl_yaml_close(struct ucddl_out *o, char c)
{
	if (o->flat)
		o->out(o->ctx, c);
}

void ucddl_yaml_tag(struct ucddl_out *o, const char *tag)
{
	ucddl_token(o);
	if (!o->flat)
		o->out(o->ctx, '!');
	ucddl_put(o, tag);
	if (o->flat)
		o->out(o->ctx, '(');
	else
		o->space = true;
}

void ucddl_yaml_untag(struct ucddl_out *o)
{
	if (o->flat)
		o->out(o->ctx, ')');
}

static void open_yaml(struct text *j, char c, const char *what, const uint8_t *start, size_t n, uint8_t depth)
{
	ucddl_yaml_open(&j->o, c, n);
}

static void next_yaml(struct text *j, size_t i, uint8_t depth, bool item)
{
	ucddl_yaml_next(&j->o, i > 0, depth, item);
}

static void colon_yaml(struct text *j)
{
	ucddl_yaml_colon(&j->o);
}

static void close_yaml(struct text *j, char c, const uint8_t *start, size_t n, uint8_t depth)
{
	ucddl_yaml_close(&j->o, c);
}

static void tag_yaml(struct text *j, const uint8_t *start, uint64_t tag)
{
	if (j->o.flat) {
		tag_text(j, start, tag);
		return;
	}

	token(j);
	j->o.out(j->o.ctx, '!');
	put_dec(j, tag, 0);
	j->o.space = true;
}

static void untag_yaml(struct text *j, size_t tags)
{
	if (j->o.flat)
		untag_text(j, tags);
}

static const struct form yaml = {
	.form     = UCDDL_TEXT_YAML,
	.object   = true,
	.secret   = "\"***\"",
	.is_short = is_short,
	.open     = open_yaml,
	.next     = next_yaml,
	.colon    = colon_yaml,
	.close    = close_yaml,
	.key      = key_word,
	.field    = field_object,
	.tag      = tag_yaml,
	.untag    = untag_yaml,
	.head     = head_token,
	.number   = number_text,
	.string   = string_text,
	.simple   = simple_text,
	.real     = real_text,
};

bool ucddl_print_yaml(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					  void (*out)(void *ctx, char c), void *ctx)
{
	return print(d, names, &yaml, put_float, out, ctx);
}

void ucddl_print_yaml_in(struct ucbor_dec *d, struct ucddl_out *o, uint8_t depth)
{
	struct text j = {
		.o         = *o,
		.d         = d,
		.f         = &yaml,
		.put_float = ucddl_text_put_float,
	};

	put_item(&j, NULL, NULL, depth);
	*o = j.o;
}

bool ucddl_is_nested(const uint8_t *p, size_t len)
{
	struct ucbor_dec d;

	ucbor_dec_init(&d, p, len);
	while (ucbor_dec_type(&d) == UCBOR_TAG)
		ucbor_dec_tag(&d);

	enum ucbor_type type = ucbor_dec_type(&d);

	return type == UCBOR_ARRAY || type == UCBOR_MAP;
}

// -----------------------------------------------------------------------------
// EDN: the value as it is, what it means in a comment

void ucddl_edn_next(struct ucddl_out *o, bool more, size_t depth)
{
	if (o->flat) {
		if (more)
			ucddl_put(o, ", ");
		return;
	}

	if (more)
		o->out(o->ctx, ',');
	ucddl_new_line(o, depth + 1);
}

void ucddl_edn_close(struct ucddl_out *o, char c, size_t n, size_t depth)
{
	if (!o->flat && n > 0)
		ucddl_new_line(o, depth);
	o->out(o->ctx, c);
}

static void next_edn(struct text *j, size_t i, uint8_t depth, bool item)
{
	ucddl_edn_next(&j->o, i > 0, depth);
}

static void close_edn(struct text *j, char c, const uint8_t *start, size_t n, uint8_t depth)
{
	ucddl_edn_close(&j->o, c, n, depth);
}

static void key_edn(struct text *j, const struct ucddl_name *name, uint8_t depth)
{
	if (name != NULL && !is_text(j->d, name->name)) {
		put(j, "/ ");
		put(j, name->name);
		put(j, " / ");
	}
	put_flat(j, depth);
}

static void field_edn(struct text *j, const struct ucddl_name *name, size_t i)
{
	if (name != NULL) {
		put(j, "/ ");
		put(j, name->name);
		put(j, " / ");
	}
}

static void number_edn(struct text *j, bool neg, uint64_t v)
{
	token(j);
	put_num(j, neg, v, 0);
	meaning(j, neg, v, " / ", " /");
}

static const struct form edn = {
	.form     = UCDDL_TEXT_EDN,
	.secret   = "\"***\"",
	.is_short = is_short,
	.open     = open_text,
	.next     = next_edn,
	.colon    = colon_text,
	.close    = close_edn,
	.key      = key_edn,
	.field    = field_edn,
	.tag      = tag_text,
	.untag    = untag_text,
	.head     = head_token,
	.number   = number_edn,
	.string   = string_text,
	.simple   = simple_text,
	.real     = real_text,
};

bool ucddl_print_edn(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					 void (*out)(void *ctx, char c), void *ctx)
{
	return print(d, names, &edn, put_float, out, ctx);
}

void ucddl_print_edn_in(struct ucbor_dec *d, struct ucddl_out *o, uint8_t depth)
{
	struct text j = {
		.o         = *o,
		.d         = d,
		.f         = &edn,
		.put_float = ucddl_text_put_float,
	};

	put_item(&j, NULL, NULL, depth);
	*o = j.o;
}

// -----------------------------------------------------------------------------
// HEX: a line per head, what it means in its comment

static void open_hex(struct text *j, char c, const char *what, const uint8_t *start, size_t n, uint8_t depth)
{
	hex_line(j, start, j->d->p, depth);
	put(j, what);
	j->o.out(j->o.ctx, '(');
	if ((*start & 0x1f) == 0x1f)
		j->o.out(j->o.ctx, '*');
	else
		put_dec(j, n, 0);
	j->o.out(j->o.ctx, ')');
}

static void close_hex(struct text *j, char c, const uint8_t *start, size_t n, uint8_t depth)
{
	// The last array or map inside can have read the break
	if ((*start & 0x1f) == 0x1f && ucbor_dec_ok(j->d)) {
		hex_line(j, j->d->p - 1, j->d->p, depth + 1);
		put(j, "break");
	}
}

static void key_hex(struct text *j, const struct ucddl_name *name, uint8_t depth)
{
	j->label = name != NULL ? name->name : NULL;
	put_item(j, NULL, NULL, depth);
}

static void field_hex(struct text *j, const struct ucddl_name *name, size_t i)
{
	if (name != NULL)
		j->label = name->name;
}

static void tag_hex(struct text *j, const uint8_t *start, uint64_t tag)
{
	hex_line(j, start, j->d->p, j->depth);
	put(j, "tag(");
	put_dec(j, tag, 0);
	j->o.out(j->o.ctx, ')');
	j->tags++;
}

static void untag_hex(struct text *j, size_t tags)
{
	j->tags -= tags;
}

static void head_hex(struct text *j, const uint8_t *end)
{
	hex_line(j, j->start, end, j->depth);
}

static void number_hex(struct text *j, bool neg, uint64_t v)
{
	head_hex(j, j->d->p);
	put(j, neg ? "negative(" : "unsigned(");
	put_num(j, neg, v, 0);
	j->o.out(j->o.ctx, ')');
	meaning(j, neg, v, " = ", "");
}

static void string_hex(struct text *j, const uint8_t *p, size_t len, bool text)
{
	if (p == NULL)
		return;

	head_hex(j, p);
	put(j, text ? "text(" : "bytes(");
	put_dec(j, len, 0);
	j->o.out(j->o.ctx, ')');
	if (text) {
		j->o.out(j->o.ctx, ' ');
		put_text(j, (const char *)p, len);
	}
	hex_content(j, p, len, j->depth);
}

static void real_hex(struct text *j)
{
	struct ucbor_dec end = *j->d;

	if (j->put_float == NULL) {
		real_text(j);
		return;
	}

	ucbor_dec_skip(&end);
	head_hex(j, end.p);
	put(j, "float(");
	j->put_float(j->d, j->f->form, j->o.out, j->o.ctx);
	j->o.out(j->o.ctx, ')');
}

bool ucddl_print_hex(struct ucbor_dec *d, const struct ucddl_names *names, ucddl_put_float put_float,
					 void (*out)(void *ctx, char c), void *ctx)
{
	static const struct form f = {
		.form   = UCDDL_TEXT_HEX,
		.secret = "***",
		.open   = open_hex,
		.close  = close_hex,
		.key    = key_hex,
		.field  = field_hex,
		.tag    = tag_hex,
		.untag  = untag_hex,
		.head   = head_hex,
		.number = number_hex,
		.string = string_hex,
		.simple = simple_text,
		.real   = real_hex,
	};

	return print(d, names, &f, put_float, out, ctx);
}
