// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#pragma once

#include <stdio.h>

// -----------------------------------------------------------------------------

static int check_fails;

#define CHECK(cond) do if (!(cond)) {                                      \
		printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond);     \
		check_fails++;                                                      \
	} while (0)

#define CHECK_RESULT() (check_fails ? (printf("%d check(s) failed\n", check_fails), 1) : 0)
