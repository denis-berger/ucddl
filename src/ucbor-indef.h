// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#pragma once

#include "ucbor.h"

// -----------------------------------------------------------------------------
// Between the decoder and ucbor-indef.c, which is only linked if ucbor_dec_init_indef() is called

struct ucbor_indef {
	size_t (*count)(struct ucbor_dec *d, enum ucbor_type type);		// after the first byte
	void   (*skip)(struct ucbor_dec *d);
};
