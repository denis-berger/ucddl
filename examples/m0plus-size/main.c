// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#if defined(PRINT)
#include "device-print.h"
#include "ucddl-text.h"
#define ENC_READING(e, r)  dev_reading_enc(e, r)
#define DEC_COMMAND(d, c)  dev_command_dec(d, c)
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

static void send(const uint8_t *p, size_t len)
{
	for (size_t i = 0; i < len; i++)
		wire[i] = p[i];
	wire_len = len;
}

static size_t receive(uint8_t *p, size_t size)
{
	size_t len = wire_len < size ? wire_len : size;

	for (size_t i = 0; i < len; i++)
		p[i] = wire[i];
	return len;
}

static uint32_t every = 60;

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
