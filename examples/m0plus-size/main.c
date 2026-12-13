// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#if defined(PRINT)
#include "device-print.h"
#include "ucddl-text.h"
#endif

#if defined(PRINT)
#include "device-print.h"
#include "ucddl-text.h"
#define ENC_READING(e, r)  dev_reading_enc(e, r)
#define DEC_COMMAND(d, c)  dev_command_dec(d, c)
#elif defined(HISTORY)
// A history and its commands: in a C array (device-array.options), or read item by item (device-stream.options). The names of the
// fields are the same, so history() below is written once
#if defined(STREAM)
#include "device-stream.h"
#else
#include "device-array.h"
#endif
#elif defined(DIRECT)
#include "device-direct.h"
#define ENC_READING(e, r)  dev_reading_enc(e, r)
#define DEC_COMMAND(d, c)  dev_command_dec(d, c)
#else
#include "device-msg.h"
#define ENC_READING(e, r)  ucddl_enc(e, &dev_reading_msg, r)
#define DEC_COMMAND(d, c)  ucddl_dec(d, &dev_command_msg, c)
#endif

// Stands for the wire: volatile, so that the compiler keeps what reads and writes it
static volatile uint8_t wire[32];
static volatile size_t  wire_len;

#if !defined(HISTORY)
static void send(const uint8_t *p, size_t len)
{
	for (size_t i = 0; i < len; i++)
		wire[i] = p[i];
	wire_len = len;
}
#endif

static size_t receive(uint8_t *p, size_t size)
{
	size_t len = wire_len < size ? wire_len : size;

	for (size_t i = 0; i < len; i++)
		p[i] = wire[i];
	return len;
}

#if !defined(HISTORY)
static uint32_t every = 60;
#endif

#ifdef PRINT
// Stands for a console
static volatile char console;

static void put(void *ctx, char c)
{
	console = c;
}

// The reading as text: printed from the structure, or encoded then printed by ucddl_print_json() with the names
static void print(const struct dev_reading *r, const uint8_t *buf, size_t len)
{
#if PRINT == 1
	dev_reading_json(r, put, NULL);
#elif PRINT == 2
	dev_reading_line(r, put, NULL);
#elif PRINT == 3
	dev_reading_yaml(r, put, NULL);
#elif PRINT == 4
	dev_reading_edn(r, put, NULL);
#else
	struct ucbor_dec d;

	ucbor_dec_init(&d, buf, len);
	ucddl_print_json(&d, &dev_reading_names, put, NULL);
#endif
}
#endif

#if defined(HISTORY)
static volatile uint32_t total;

// A history: its id and the arguments of its commands, the last command kept
static void history(const uint8_t *buf, size_t len)
{
	struct ucbor_dec   d;
	struct dev_history h;
	uint32_t           sum = 0;

#if defined(STREAM)
	struct ucddl_iter    it;
	struct dev_command   c;

	if (!dev_history_dec_begin(&d, &h, &it) || !ucbor_dec_done(&d))
		return;

	while (dev_history_cmds_next(&d, &it, &c)) {
		if (c.has_arg)
			sum += c.arg;
	}
	if (!dev_history_dec_end(&d, &it))
		return;
#else
	if (!dev_history_dec(&d, &h) || !ucbor_dec_done(&d))
		return;

	for (uint8_t i = 0; i < h.cmds_n; i++) {
		if (h.cmds[i].has_arg)
			sum += h.cmds[i].arg;
	}
#endif
	total = h.id + sum;
}

void reset()
{
	for (;;) {
		uint8_t buf[64];

		history(buf, receive(buf, sizeof(buf)));
		wire[2] = (uint8_t)total;
	}
}

#else
void reset()
{
	for (;;) {
		struct dev_reading r = {
			.id           = 7,
			.temp         = (int16_t)wire[0],
			.has_humidity = wire[1] != 0,
			.humidity     = wire[1],
		};
		uint8_t            buf[32];
		struct ucbor_enc   e;

		ucbor_enc_init(&e, buf, sizeof(buf));
		if (ENC_READING(&e, &r)) {
			send(buf, e.len);
#ifdef PRINT
			print(&r, buf, e.len);
#endif
		}

		struct dev_command c;
		struct ucbor_dec   d;

		ucbor_dec_init(&d, buf, receive(buf, sizeof(buf)));
		if (DEC_COMMAND(&d, &c) && ucbor_dec_done(&d) && c.cmd == DEV_CMD_EVERY && c.has_arg)
			every = c.arg;
		wire[2] = (uint8_t)every;
	}
}
#endif

