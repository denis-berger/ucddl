# Direct code size: how to write and design the CDDL

With `--direct`, each root is C code that calls `ucbor`. Its size does not come from a fixed engine but from the CDDL itself: each
field, check, choice and nested rule is code. This document measures what each construct costs on a Cortex-M0+, and gives the ways to
write the CDDL, and to design the protocol, so that this code is small.

## How it was measured

Cortex-M0+, `-Os`, `-ffunction-sections -fdata-sections`, `--gc-sections`, newlib-nano, as `examples/m0plus-size`. For each CDDL, a
`main.c` calls each root once, from structures in globals so that nothing is folded at build time. The size is text + data, minus that
of an empty program: what ucddl adds, with `ucbor`, the functions of the C library that it calls, and the calls themselves (about
20 B per root). Unless said otherwise, the fields are `uint .size 1`, and `=enc` / `=dec` is the `root=` of the message.

The numbers are bytes, rounded by the alignment of the functions (4 B): differences under 8 B are noise.

`tools/size-m0.py` measures a CDDL this way. It needs `arm-none-eabi-gcc`:

```
tools/size-m0.py proto.cddl proto.options            # direct code
tools/size-m0.py proto.cddl - --tables               # tables
tools/size-m0.py proto.cddl - --lean --syms          # other options of ucddl.py, and each function that is linked
```

Its `measure()` takes the CDDL as text too, for scripts that compare variants.

## Where the bytes go

Two parts:

- **The runtime**: the functions of `ucbor` and of the C library that the generated code calls. Each one is linked once, at its first
  use, whatever the number of fields that use it.
- **The generated code**: one function for each rule that is a structure, and a few bytes for each field.

For `examples/m0plus-size` (1204 B), the generated code is 242 B; the rest is the runtime: `get_head` 192, `memset` 166, `memcpy` 140,
`ucbor_enc_head` 98, `ucbor_dec_skip` 94... `memset` (the decoder clears the structure) and `memcpy` are usually in the program anyway.

The smallest program is therefore about 380 B for an encoder, 520 B for a decoder, 900 B for both, and each field then adds 10 to 25 B.
What makes a protocol large is rarely the number of fields: it is the constructs that link a large piece of runtime (floats, text
keys), and those that make the generator write a function or a loop of its own (choices tried one after the other, nested maps).

## Cost of a field

A map `{ 0 => x, 1 => x }`, then 1 and 4 fields of each type added. *First* is what the first field of this type adds, the runtime it
links included. *Each* is what each other field adds.

| Type | Encoder first | each | Decoder first | each |
|---|---|---|---|---|
| `uint .size 1`, `.size 2`, `.size 4`, `.size 8` | 24 | 19 | 24-32 | 19-24 |
| `0..100`, `0..1000` (unsigned range) | 28-32 | 24 | 24 | 21-24 |
| `10..100` (lower limit not 0) | 32 | 28 | 36 | 23 |
| `-100..100`, `int`, `nint` | 40-56 | 23-33 | 92-96 | 25-28 |
| `bool` | 24 | 24 | 56 | 20 |
| `true` | 32 | 29 | 68 | 19 |
| `&(a: 0, b: 1, c: 2, d: 3)` | 28 | 24 | 24 | 21 |
| `&(a: 0, b: 5, c: 9, d: 30)` (holes) | 64 | 35 | 120 | 24 |
| `"red" / "green" / "blue"` (text enum) | 50 | | 174 | |
| `uint .bits f` | 28 | 24 | 24 | 21 |
| `tstr`, `bstr` | 48 | 23 | 56 | 24 |
| `tstr .size (0..16)`, `bstr .size 16` | 56 | 25 | 68 | 25 |
| `float32` | 52 | 20 | **820** | 20 |
| `float64` | 248 | 23 | 304 | 21 |
| `float16` | **556** | 25 | **852** | 20 |
| `5`, `null` (fixed value) | 36 | 20 | 52 | 8 |
| `"ab"` (fixed text) | 28 | 23 | 88 | 8 |
| `#6.1(uint .size 4)` | 36 | 31 | 44 | 44 |
| `? uint .size 1` | 32 | 29 | 28 | 24 |
| `? (0..100) .default 3` | 44 | 39 | 40 | 28 |
| `? tstr` | 60 | 36 | 60 | 23 |
| `uint .size 1 / null` | 36 | 39 | 76 | 35 |

What it says:

- **A field is about 20 B**, whatever its C type: the size of an integer is free. `uint .size 1` and `uint .size 8` cost the same.
- **A check is 4 to 8 B** for an unsigned range from 0, a bit more with a lower limit. A range that is exactly the C type
  (`.size 1`, `.size 2`, `.size 4`) has no check at all.
- **Signed integers** link `ucbor_dec_i32` (62 B) and `ucbor_enc_int` once: about 70 B for the decoder, then nothing more.
- **Floats on the decoder link 300 to 850 B**: the decoder reads all the sizes and converts them. `float64` is the cheapest to
  decode, `float32` and `float16` add the conversions. On the encoder, `float32` is cheap, `float16` is not.
- **Text** constants: a fixed value or an enum links `ucbor_dec_fixed()` (about 50 B), a key `ucbor_dec_same()` (170 B).
- An **optional field** adds its flag test: about 10 B. A `.default` adds the comparison with the default to the encoder.

## Maps and arrays

| Fields | Map, encoder | Array, encoder | Map, decoder | Array, decoder |
|---|---|---|---|---|
| 1 | 380 | 368 | 620 | 524 |
| 2 | 404 | 380 | 824 | 712 |
| 8 | 524 | 452 | 924 | 796 |
| 16 | 684 | 524 | 1020 | 908 |

- The **encoder** of an array is half the size of that of a map: 9 B a field against 20, as it does not write the keys.
- The **decoder** of a map is a `switch` in a loop: 100 to 200 B more than an array at first, then 12 B a field, slightly less than
  an array (14 B), whose items are tested one by one. From 2 fields on, it links `ucbor_dec_key()` and its check of keys that are
  there twice: the step from 620 to 824 B.

### Keys

| 8 fields | Encoder | Decoder |
|---|---|---|
| keys 0 to 7 | 524 | 924 |
| keys 30 to 37 | 524 | 984 |
| keys 24 to 39 (16 fields) | 684 | 1172 (1020 with 0 to 15) |
| keys -1 to -8 | 532 | 972 |
| text keys `f0: x` | 596 | **1264** |

- **Keys 0 to 31**: `ucbor_dec_key()` checks that a key is not there twice with one bit mask. Above 31, each `case` checks it itself:
  10 B more per field. Keys 0 to 23 are also one byte on the wire.
- **Negative keys** (`-1 => x`, as COSE) link `ucbor_dec_ikey()`: about 50 B more, once.
- **One text key makes the whole map a chain of comparisons**: each key is compared with `ucbor_dec_same()` instead of a `switch`, for
  all the fields of the map, integer keys included. 340 B more for 8 fields. Do not add a single text key to an integer map.

### Optional fields and items

| | Encoder | Decoder |
|---|---|---|
| `[a, b, c, d]` | 404 | 740 |
| `[a, b, c, ? d]` (optional at the end) | 420 | 744 |
| `[? a, b, c, d]` (optional before others) | 440 | 988 |
| `[a, b, c, d / null]` | 416 | 848 |
| map of 16 required fields | 684 | 1020 |
| map of 16 optional fields | 840 | 1088 |
| map of 16 optional fields with `.default` | 904 | 1024 |
| map of 8 + an optional group of 8 | 752 | 1232 |
| array of 8 + an optional group of 8 at the end | 592 | 972 |

- In an array, **optional items only at the end**. One before others costs 250 B in the decoder, which has to know which items are
  there. The encoder counts them from the flags, except with `--lean`, where it writes the items, then counts them and moves them to
  put the header in front, as the tables do (600 B more): what a failed encoder leaves is then the same.
- **An optional group in a map** (`? (a: x, b: y)`) checks in the decoder that all or none are there: 300 B more than optional fields.
  In an array, at the end, it is cheap.
- `x / null` costs a type test in the decoder: about 100 B more than `? x` at the end of an array.

## Nested rules, groups and reuse

| | Encoder | Decoder |
|---|---|---|
| flat map of 8 | 524 | 924 |
| map of 4, one of them a map of 4 | 528 | 1004 |
| map of 4, two of them the same map of 3 | 520 | 996 |
| map of 4, two of them different maps of 3 | 568 | 1096 |
| 2 roots that use the same group (`~g`, 8 fields) | 800 | 1208 |
| 2 roots without anything in common | 800 | 1216 |
| 2 roots that use the same rule (map of 8) | 692 | 1184 |
| 1 root that uses this rule | 568 | 1016 |

- **A rule is a function, a group is copied**: the fields of a group (`g`, `~g`) are written in each map that uses it. Two roots that
  share a group of 8 fields cost the same as if they shared nothing. Two roots that share a rule (a nested map) share its code: 108 B
  less here, more for a larger rule.
- **A nested map costs about 80 B in the decoder** (its loop), nothing in the encoder. Nest when a rule is used in several places; do not
  nest only to organize the fields.
- Rules that are written the same way but are different rules are not merged: name one rule and use it.

## Lists

| `{ 0 => list }`, `max=4` | Encoder | Decoder |
|---|---|---|
| `[* uint .size 1]` | 412 | 844 |
| `[* uint .size 1]`, `max=16` | 412 | 844 |
| `[* 0..31]` with `bits=u32` | 476 | 864 |
| `{ * (0..20) => uint .size 1 }` | 436 | 856 |
| `[* [a, b, c]]` | 456 | 944 |
| `[* { 0 => a, 1 => b, 2 => c }]` | 492 | 996 |
| `[* (a, b, c)]` (group, items in the same array) | 448 | 1128 |

- A list costs its loop, about 30 B, whatever its `max=`.
- **A list of groups**, `[* (a, b, c)]`, puts all the items in one array: its count is that of the list times 3. The decoder needs
  180 B more than for `[* [a, b, c]]`. The encoder counts them as above: the same size, except with `--lean` (600 B more), and when
  the group has an optional item, a `raw` field, or alternatives of different sizes.
- A list of arrays is cheaper than a list of maps, as everywhere else.

## Choices: one message among several

The way a receiver knows which message it has is the largest design choice. Four messages, each with 3 fields, decoder only:

| | 2 kinds | 4 kinds | 8 kinds |
|---|---|---|---|
| A. A root for each, the transport says which (CoAP path, port...): arrays | 864 | 1140 | 1688 |
| A. Same, maps | 1040 | 1368 | 2020 |
| D. One map, one optional key for each kind: `{ ? 0 => a, ? 1 => b, ... }`, `a` an array | 1012 | 1272 | **1548** |
| H. A tag for each kind: `#6.100(a) / #6.101(b) / ...`, `a` an array | 896 | **1136** | 1624 |
| F. Arrays whose first item is the kind: `[0, x, y, z] / [1, x, y, z] / ...` | 936 | 1216 | 1676 |
| B. Maps with a key for the kind: `{ 0 => 0, 1 => x, ... } / { 0 => 1, ... }` | 1124 | 1484 | 2152 |
| G. `[0, a // 1, b // ...]`, `a` an array | 1040 | 1416 | 2052 |
| G. Same, `a` a map | 1204 | 1640 | 2368 |

- **A choice of the type `a / b / c`** is the first alternative that fits. Each alternative is a function of its own, with its own
  checks of the fixed values: 60 to 130 B per alternative, on top of its fields.
- **From 4 alternatives that each start with another tag (H), or are arrays whose first item is another fixed number from 0 to 23
  (F, G)**, the decoder reads this tag or this byte once and goes to the alternative that has it, with a `switch`. Below 4, it tries
  them in order: saves its state, decodes an alternative, starts again with the next one if it fails. Both give the same result.
- **A map of optional members** (D) is decoded by one `switch`: each kind only adds a `case` and its own decoder. It is the smallest
  decoder from 5 kinds on, and it can carry several commands in one message. Its encoder is larger than that of a choice (636 B against
  440 to 480 for 3 kinds): use it for what the device receives.
- **A tag** (H) is the smallest discriminator up to 4 kinds.
- **A key for the kind in a map** (B) is the most expensive: each alternative is a whole map decoder, with its loop and its key
  checks, and all are tried in order, as the key can be anywhere in the map.
- Several roots (A) are the cheapest for few kinds when the transport already tells the messages apart: each root is a public
  function, and the program calls each one.

## Options and flags

The same CDDL, with options that remove checks. Bytes, encoder and decoder of each root:

| CDDL | Tables | `--direct` | `--no-enc-limits` | `--no-dec-limits` | `--lean` | `--lean --no-dec-limits` |
|---|---|---|---|---|---|---|
| `examples/m0plus-size` | 2304 | 1204 | 1176 | 1204 | 1132 | 1132 |
| `examples/hello` | 2604 | 1572 | 1544 | 1560 | 1464 | 1452 |
| `examples/config` | 3064 | 2068 | 2020 | 2020 | 1960 | 1908 |
| `examples/secure` | 3852 | 2275 | 2231 | 2243 | 2143 | 2103 |
| `examples/keys` | 3556 | 2997 | 2937 | 2957 | 2681 | 2661 |
| EDHOC | 3296 | 1580 | 1568 | 1580 | 1560 | 1560 |
| COSE | 3964 | 2927 | 2927 | 2927 | 2911 | 2911 |
| SenML | 5908 | 3604 | 3604 | 3604 | 3580 | 3580 |

The flags save 2 to 10 %. The way the CDDL is written changes the size by 2 or 3 times (see the case study). Other options:

- **`root=enc`, `root=dec`**: a root used in one direction only does not link the other one. A root without direction has both: about
  the sum of the two.
- **`skip`** removes a field from the structure and from the code: the decoder skips it, with the function it already has.
- **`raw`** keeps a nested part as bytes: no code for its fields. The program decodes it with `ucbor` if it needs it, or never.
- **`type=`** changes the C type, not the code: a field costs the same with any integer size.
- **`cstr`** links `strlen` and `ucbor_enc_tstr()`: 124 B more than views for 4 fields. Only worth it if the program has C strings
  and `strlen` anyway.
- **`inline`** for a `bstr` of fixed size copies the bytes: 160 B more in the decoder than views for 4 fields, 12 B less in the
  encoder.

## Case study: a sensor node

The same protocol, designed 5 ways. The node sends a `reading` (id, time, temperature, humidity, battery, status, an optional position)
and receives a `command` among 5 (interval, threshold, reboot, LED color, name). Bytes:

| Version | Direct | Tables | Encoder of `reading` | Decoder of `command` | A reading on the wire | A threshold command |
|---|---|---|---|---|---|---|
| v1. JSON-like: text keys, floats, text enums, maps | 3569 | 4536 | 304 | 1072 | 61 | 46 |
| v2. Integer keys, scaled integers, integer enums | 2310 | 3160 | 300 | 728 | 23 | 11 |
| v3. Arrays, the kind of command first | 1922 | 3056 | 236 | 536 | 17 | 7 |
| v4. v3, the commands a map of optional members | 1744 | 2928 | 236 | 276 | 17 | 8 |
| v5. v4, unsigned integers whose range is their C type | 1576 | 2604 | 168 | 256 | 18 | 10 |

The sizes of the encoder and the decoder are those of the generated functions: the rest is the runtime. v1 links the floats (`narrow`,
`widen`, `get_f64`, about 400 B) and `ucbor_dec_same`. v5 links only what reads and writes unsigned integers and texts.

```
; v1: 3569 B
reading = {                                                  ;@ root=enc
  "id": tstr .size (1..16), "ts": uint, "temp": float32, "hum": float32, "batt": float32,
  "status": "ok" / "low-battery" / "sensor-fault",
  ? "loc": { "lat": float64, "lon": float64 },
}
command = set-interval / set-threshold / reboot / set-led / set-name   ;@ root=dec
set-interval  = { "cmd": "interval",  "seconds": uint }
set-threshold = { "cmd": "threshold", "sensor": "temp" / "hum", "low": float32, "high": float32 }
reboot        = { "cmd": "reboot" }
set-led       = { "cmd": "led", "color": "red" / "green" / "blue" }
set-name      = { "cmd": "name", "name": tstr .size (1..16) }
```

```
; v4: 1744 B
reading = [                                                  ;@ root=enc
  id: uint .size 4,
  ts: uint .size 4,
  temp: -400..1250,                                          ; 0.1 °C
  hum: 0..1000,                                              ; 0.1 %
  batt: 0..5000,                                             ; mV
  status: &(ok: 0, low-battery: 1, sensor-fault: 2),
  ? lat: -900000000..900000000,                              ; 1e-7 degree
  ? lon: -1800000000..1800000000,
]
command = {                                                  ;@ root=dec
  ? &(interval: 0)  => 1..86400,
  ? &(threshold: 1) => [sensor: &(s-temp: 0, s-hum: 1), low: -400..1250, high: -400..1250],
  ? &(reboot: 2)    => true,
  ? &(led: 3)       => &(red: 0, green: 1, blue: 2),
  ? &(name: 4)      => tstr .size (1..16),
}
```

v5 goes further than most protocols should: without signed values and limits, the program checks them itself, and a value out of
range is no longer refused at the interface. v4 is the reasonable point: it keeps the limits, and they cost little.

## Checklist

When writing the CDDL of an existing protocol, where the wire format is given:

1. Give each root its direction: `root=enc` or `root=dec`.
2. Make each part that the program does not use `skip`, and each part it only passes on `raw`.
3. Use rules, not groups, for what several messages have in common, and one rule for structures that are the same.
4. Do not write limits that the program does not need: a range that is the C type (`uint .size 2`) has no check.
5. Prefer `[* [a, b]]` to `[* (a, b)]` if the protocol is yours: a smaller decoder, and a smaller encoder with `--lean`.
6. Then `--no-enc-limits`, `--no-dec-limits` or `--lean`, for 2 to 10 % more.

When designing the protocol:

1. **No floats where the decoder is small.** A scaled integer (`-400..1250` in 0.1 °C) is smaller in code and on the wire; `div=10`
   gives the real value in the JSON. If a float is needed, `float64` is the cheapest to decode, `float32` to encode.
2. **Integer keys, 0 to 23**, never mixed with a text key in the same map. Unsigned keys if possible.
3. **Arrays for records** whose fields are always there: half the encoder of a map, and a smaller message. Optional items only at the end.
   Maps where fields are often absent, or where the protocol must grow with new optional fields.
4. **Integer enums from 0 (or 1), without holes**: one comparison. Not text.
5. **One message among several**: a tag for each kind, or a root for each one if the transport tells them apart; a map of optional
   members (`{ ? 0 => a, ? 1 => b }`) from 5 kinds on. Not a choice of maps that differ by a key.
6. **Unsigned integers** if the values are never negative: signed ones link 70 B more in the decoder.
7. **Avoid `bstr .cbor`** in the encoder: it encodes the content, then moves it to put the length in front (130 B). A tag costs 16 B.
8. **Nest only what is used in several places**: each nested map is a loop in the decoder.

## What the generator does, and what it does not

From these measures, `ucddl.py` (FORMAT 5) generates smaller code where the CDDL cannot avoid it. Each change was measured on the CDDL
of this document, the examples and `tests/msg.cddl`, and kept only where it is smaller: together 5300 B less over the 79 programs,
4100 B with `--lean`, none of them larger. They accept, refuse and write the same as before, and as the tables.

| Change | Saves |
|---|---|
| The count of an array is written first when the items are known from the structure: `[* (a, b, c)]`, `[? a, b, c]`. Not with `--lean`, nor with a `raw` field inside | 620 B in the encoder |
| `ucbor_dec_fixed()` checks a fixed value, instead of `ucbor_dec_skip()` and `memcmp()` in the code of each one. From 4 different values of one byte, or from one of several bytes | 300 B in the JSON-like case study, 250 B in `msg.cddl` |
| A choice of 4 alternatives or more, each with another tag or another fixed first byte, reads it once and goes to its alternative | 25 to 30 B per alternative |
| `insert()`, which puts a header in front of what was encoded (`bstr .cbor`), moves the bytes itself: `memmove()` is not linked | 164 B |

Not done:

- **One function for structures that are the same** (two rules of the same members and checks, or the inline rules that COSE has
  three times for `label`): 316 B less on COSE if a function takes the other structure through a cast, but this breaks the rule of
  C that an object is read through its own type, and GCC uses that rule to reorder the accesses. Through a copy of the structure,
  which C allows, 240 B less on COSE, but up to 92 B more where the copy links `memcpy()`. The way to do it is in the compiler: one C
  structure for the inline rules that are the same. That changes the names of the structures in the header, for the tables too.
- **A choice of maps that differ by the value of a key** (B): the key can be anywhere in the map, so reading it first means reading
  the map twice. Not measured.
