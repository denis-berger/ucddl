// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include "ucddl.h"

// Unsigned values and lengths. low > high: no limits
bool ucddl_in_limits(const struct ucddl_msg *m, const struct ucddl_field *f, uint64_t v)
{
	uint32_t low  = m->t->lim[f->aux];
	uint32_t high = m->t->lim[f->aux + 1];

	return low > high || (v >= low && v <= high);
}
