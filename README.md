# ucddl

ucddl compiles CDDL (RFC 8610) to metadata: compact tables that describe the messages, used by a small generic library to encode and decode them as CBOR. It is to CDDL what [nanopb](https://github.com/nanopb/nanopb) is to [Protocol Buffers](https://protobuf.dev).

The compiler generates C for now, the tables and the matching structures. Other languages may follow. The library is in C11, for microcontrollers: no allocation, and only what the CDDL uses is linked. Little endian only.

| File | Content |
|---|---|
| `src/ucbor*` | Encoder and decoder, item by item. No recursion |
| `src/ucddl.h`, `src/ucddl.c`, `src/ucddl-enc.c`, `src/ucddl-dec.c` | Structures to CBOR and back, with tables generated from CDDL |
| `src/ucddl-text*` | CBOR to JSON and to text for people (YAML, EDN, annotated hex), with names generated from CDDL |
| `tools/ucddl.py` | The compiler: CDDL to C. Only needs Python 3.10 or later |
| `tools/cddlparser` | Copy of [cddlparser](https://github.com/tidoust/cddlparser) 0.6.0, not modified |
| `tools/ucddl.cmake` | Generates the C files when the CDDL, the options or `ucddl.py` changed. Without Python, stops the build if they are older |
| `tools/size-m0.py` | What a CDDL adds to the flash of a Cortex-M0+, direct or tables: see [docs/direct-code-size.md](docs/direct-code-size.md) |
| `ucddl-config.cmake`, `pyproject.toml` | CMake package (`find_package(ucddl)`, target `ucddl::ucddl`) and Python package (`ucddl` command, with the C library) |
| `examples` | From a first message to COSE, SenML and EDHOC, recursive rules, streams, protected messages, and the size on Cortex-M0+ |

**What the CDDL does not use is not linked**: the generated tables refer to one handler for each kind of field. This needs `-ffunction-sections -fdata-sections` and `--gc-sections`. 
With `--direct`, the compiler writes code that calls the encoder and the decoder of `ucbor` instead of tables: see [Direct code](#direct-code).

## Use

```
ucddl.py proto.cddl proto.options abc -o proto-msg            # proto-msg.h and .c, prefix abc_
ucddl.py proto.cddl proto.options abc -o proto-msg --names    # also the names for the JSON
```

In a CMake project, as a submodule:

```cmake
add_subdirectory(ucddl)
target_link_libraries(app ucddl)              # or ucddl::ucddl

include(ucddl/tools/ucddl.cmake)
ucddl_generate(proto.cddl proto.options abc proto-msg --names)
add_executable(app main.c proto-msg.c)
```

Or as a Python package, without the repository: `pip install path/to/ucddl`, or `pip install git+<url of this repository>`. It has a
`ucddl` command, which is `ucddl.py`, and the C library with the same version as the compiler. `ucddl --cmake-dir` prints the folder of
its CMake package:

```cmake
execute_process(COMMAND ucddl --cmake-dir OUTPUT_VARIABLE UCDDL_DIR OUTPUT_STRIP_TRAILING_WHITESPACE)
find_package(ucddl CONFIG REQUIRED PATHS ${UCDDL_DIR} NO_DEFAULT_PATH)

ucddl_generate(proto.cddl proto.options abc proto-msg --names)
add_executable(app main.c proto-msg.c)
target_link_libraries(app ucddl::ucddl)
```

The same `find_package()` also works on a submodule: `PATHS ucddl`. Both ways give the same target, `ucddl::ucddl`, and the same
`ucddl_generate()` and `ucddl_check()`. The package carries a copy of `tools/` for CMake, so that the build runs with any Python 3.10 or
later, not only the one where the package is installed. The `ucddl` command needs `cddlparser==0.6.0` from PyPI, the same as
`tools/cddlparser`.

`ucddl_generate()` writes the files next to the CDDL, so they can be kept in git: the same input gives the same bytes. Without Python 3.10, it only
checks them as `ucddl_check(proto.cddl proto.options proto-msg.h)` does: their `// sha256` line must match the CDDL, the options and the `FORMAT` of `ucddl.py`.
`FORMAT` is the version of what `ucddl.py` writes: a change of `ucddl.py` that does not change the C keeps the files as they are. When the C
changes, increase `FORMAT` and write the line that `test_format` gives in `tests/format.txt`; the test fails if one of the two is forgotten.

```c
struct abc_status s = { .temp = 21 };
if (!ucddl_enc(&enc, &abc_status_msg, &s))		// nothing is added
	...

struct abc_reply r;
if (!ucddl_dec(&dec, &abc_reply_msg, &r) || !ucbor_dec_done(&dec))
	...
```

Each root also has the functions of [Direct code](#direct-code), which call the tables: `abc_status_enc(&enc, &s)` is
`ucddl_enc(&enc, &abc_status_msg, &s)`, and `abc_reply_dec(&dec, &r)` is `ucddl_dec(&dec, &abc_reply_msg, &r)`. Code that uses them builds in both modes,
and the `.h` of both modes declares the same structures and functions.

- The limits of the CDDL are checked in both directions.
- Texts and byte strings point into the buffer that was decoded: keep it as long as the structure. For the encoder, `p == NULL` is absent or null, except for a required one that cannot be null: it is then empty.
- Unknown map keys and additional array items are skipped.
- A map that has the key of a field twice is refused. This is not checked for unknown keys, nor for lists of entries (`{ * tstr => x }`), which have all of them.
- Indefinite lengths are refused, unless the decoder starts with `ucbor_dec_init_indef()`. It then accepts arrays and maps of an indefinite length, also inside `.cbor`, at most 16
  levels. Their content is read twice, to count the items. 340 bytes of flash, only linked if it is called, and about 900 bytes of stack for 16 levels (Cortex-M0+, calculated). `raw`
  keeps the item as it was. The encoder refuses such an item in an array with repeated items, or with optional ones before others, because it counts the items there.
- Strings in chunks have no single place in the buffer, so they are only accepted where they are skipped or `raw`. To read them, call `len = ucbor_definite(buf, len)` first: it
  rewrites the message in the same buffer with definite lengths, and joins the chunks. It does not change the inside of a byte string, and needs a place for a count above 255. 434 bytes of flash.
- If the `.h` says that the decoder needs it (recursive rules, or the option `ptr`), give it memory after init: `ucbor_dec_mem(&dec, buf, sizeof(buf), 4)`. See [Recursive rules](#recursive-rules).
- The encoder writes definite lengths. For a stream, `ucbor_enc_indef()`, the items, then `ucbor_enc_break()`.
- With code written by hand on the decoder: `ucbor_dec_close()` after the last item of each array and map, only needed for indefinite lengths.
  `ucbor_dec_key()` and `ucbor_dec_ikey()` read the key of a map entry as a number for a `switch`, and refuse a key that is there twice.

### Text

`ucddl_print_json(&dec, &abc_reply_names, out, ctx)` writes JSON, one character at a time to `out`, with the names of `--names`, or NULL
for none. The same message for people, in other forms (here with the names of `examples/hello`):

| Function | Text |
|---|---|
| `ucddl_print_line()` | `{id: 7, temperature: 21.5, humidity: 40, label: "kitchen"}` |
| `ucddl_print_yaml()` | `id: 7`, then `temperature: 21.5`, one per line: YAML that is read, not parsed |
| `ucddl_print_edn()` | `{ / id / 1: 7, / temperature / 2: 215 / 21.5 /, ... }`: the diagnostic notation of RFC 8949, the CBOR as it is, the names in comments |
| `ucddl_print_hex()` | `18d7    # unsigned(215) = 21.5`: a line per item, its bytes and what they are, as on cbor.me |

Unlike JSON, all of them show floats, tags (`1(1700000000)`, YAML `!1`), byte strings (`h'0a1b'`), `undefined` and `simple(16)`. EDN and YAML put an
array, or a map of 4 members at most, on one line if nothing in it is an array or a map. What is `secret` is `"***"` in all of them.
An array with names is printed as an object, except items at fixed places then a list, `[a: x, 1* y]`: an array, whose items have
their names inside, `[1, {p: 2}, {p: 3}]`, and their enums.

Each function only links its own form. Their `put_float`: NULL writes floats in hexadecimal and does not link them, `ucddl_text_put_float`
writes them as numbers. `ucddl_text(&dec, names, UCDDL_TEXT_EDN, out, ctx)` takes the form at run time: it links all of them, and the floats.
What they add on a Cortex-M0+, with `-Os`, `--gc-sections` and newlib-nano, the functions of the decoder that they use included:

| Called | Bytes |
|---|---|
| `ucddl_print_json()` | 3929 |
| `ucddl_print_line()` | 4157 |
| `ucddl_print_yaml()` | 4500 |
| `ucddl_print_edn()` | 4381 |
| `ucddl_print_hex()` | 4541 |
| `ucddl_print_json()` and `ucddl_print_line()` | 4661 |
| `ucddl_print_line()` with `ucddl_text_put_float` | 9447 |
| `ucddl_text()`: the five, and the floats | 11937 |

## Direct code

```
ucddl.py proto.cddl proto.options abc -o proto-msg --direct     # also with --names
```

```cmake
ucddl_generate(proto.cddl proto.options abc proto-msg --direct)
```

The same structures and the same functions, but a function for each root instead of its table. The generic encoder and decoder (`ucddl-enc.c`, `ucddl-dec.c`) and
their handlers are then not linked, only `ucbor`:

```c
if (!abc_status_enc(&enc, &s))			// nothing is added
	...
if (!abc_reply_dec(&dec, &r) || !ucbor_dec_done(&dec))
	...
```

It accepts and refuses the same messages, and writes the same bytes and the same structures: the tests compare both on random CDDL and on
the CDDL of `tests/`. Everything else is as with the tables: `ucbor_dec_mem()` for recursive rules, `ucbor_dec_init_indef()`, and the names of
`--names` for `ucddl_print_*()`. The files say `// direct: calls ucbor, no tables` on their third line.

Its header is that of the tables without the `extern const struct ucddl_msg` of the tables. To build either one from the same header, `--header`
writes no `.h` and the `.c` includes that of the tables, made with the same CDDL, options, `-I` and `--names`. Not with `print=`, whose
functions are only in the header of `--direct`:

```cmake
ucddl_generate(proto.cddl proto.options abc proto-msg)
ucddl_generate(proto.cddl proto.options abc proto-direct --direct --header proto-msg)	# proto-direct.c includes proto-msg.h
```

With `--no-enc-limits` too, the encoder does not check the limits of the values (ranges, lengths of strings, values of an enum, masks):
the caller gives valid ones, and a wrong one is sent as it is. The counts of the lists and of the typed arrays are still checked, as they keep
the encoder in the structure. What the tables encode, it encodes the same. The decoder is the same. With the tables, the same is
`-DUCDDL_LEAN` when building `src/` (`target_compile_definitions(ucddl PRIVATE UCDDL_LEAN)`): the values of an enum and the lists of
numbers stored as bits are still checked there. It saves 60 to 190 B on the examples below.

Fewer checks, for a smaller decoder, also with `--direct`. They never let the code out of the structure or of the buffer:

- `--lean`: `--no-enc-limits`, and an encoder that fails leaves what it wrote. The decoder takes the last value of a key that is there
  twice, and does not read the end of the maps and arrays: lengths must be definite, an indefinite one is refused.
- `--no-dec-limits`: the decoder does not check the limits of the CDDL (ranges, lengths of strings, values of an enum, masks, `true`
  only), only that a value fits in its C type. A program that relies on a limit, to copy a string of 8 bytes at most for example,
  must then check it.

Both keep every check where a failure is tried again: in what a choice of the first that fits or a group choice tries, and in an
optional item of an array. In a `soft` field `--lean` applies, but the limits stay: they decide if the field is refused. What the
tables accept with definite lengths, they decode the same, except a `soft` field that only `--lean` accepts.

Which one is smaller depends on the CDDL. A small protocol is about half the size with direct code, as the generic engine is no longer
linked. Many messages with the same fields can be smaller with tables, which share one engine. Direct code shares the first fields that the
maps of the alternatives of a choice have in common, when their structures start the same way, as in SenML. On Cortex-M0+, `-Os`,
`--gc-sections` and newlib-nano, each root of the CDDL called once: what ucddl adds, with ucbor and the functions of the C library it calls.

| CDDL | Tables | Direct |
|---|---|---|
| `examples/m0plus-size` | 2316 B | 1248 B |
| `examples/hello` | 2616 B | 1616 B |
| `examples/stream` | 2688 B | 1452 B |
| `examples/config` | 3072 B | 2112 B |
| `examples/secure` | 3840 B | 2343 B |
| `examples/tree` | 2660 B | 1556 B |
| EDHOC `message_1` | 3308 B | 1624 B |
| COSE_Sign1, its headers and `Sig_structure` | 3976 B | 2983 B |
| SenML | 5920 B | 3648 B |

`examples/m0plus-size` prints 2380 B and 1312 B: its `main.c` does more.

One file is direct or tables: build both and compare with `arm-none-eabi-size`, as `examples/m0plus-size` does.

What each construct of the CDDL costs in direct code, and how to write and design the CDDL for a small one: [docs/direct-code-size.md](docs/direct-code-size.md).

### Printers of the structures

With `--direct`, `print=json,line,yaml,edn` on a root (any of them) also generates a function for each form, which prints the structure
itself: no buffer, no decoder, no `_names` tables. The names, the enums, `div` and `secret` are known to the generator.

```
reading print=json,yaml                                     # options file, or ;@ root print=json,yaml in the CDDL
```

```c
abc_reading_json(&r, out, ctx);         // {"temp":21.5,"state":"open"}
abc_reading_yaml(&r, out, ctx);
```

Their text is that of `ucddl_print_*()` for the message that `_enc()` writes, with the names of `--names` (floats as numbers, as with
`ucddl_text_put_float`): the tests compare both on random CDDL and on the CDDL of `tests/`. They do not check the limits: a value out of
its range is printed as it is, only the counts of the lists keep them in the structure. A choice whose `type` is unknown is `null`.

- A `.cbor` field is printed as the bytes of its encoding: the printer encodes it first, in a buffer of the caller. Only the roots that
  have one take it: `abc_x_json(&x, buf, sizeof(buf), out, ctx)`. `null` if it does not fit. They need the encoder.
- A `raw` field is printed by `ucddl_print_*()`, without names: the generic printer is then linked.
- Not yet: `.cborseq`, a group as root (a CBOR sequence), a choice whose name depends on the sign of a number, an optional group
  choice in an array. `ucddl.py` refuses them.

On Cortex-M0+, `-Os`, `--gc-sections` and newlib-nano, `examples/m0plus-size` (3 fields, one an `int` with `div`): what printing its
`reading` adds to the direct encoder. Most of it is the formatting of the numbers and `__udivsi3`, shared with any division:

| How | Bytes |
|---|---|
| `dev_reading_json()` | 661 |
| `dev_reading_line()` | 660 |
| `dev_reading_yaml()` | 966 |
| `dev_reading_edn()` | 840 |
| Encoded, then `ucddl_print_json()` with `--names` | 3433 |

## CDDL

| CDDL | C |
|---|---|
| map whose keys are named constants, 0 to 255 | structure. The C name is the one of the constant without its prefix (`conf-inputs`: `inputs`). If two of the map are then the same (`a-label`, `b-label`), all keep their whole name |
| `&(name: 1) => x` | same, the field is `name`, without removing a prefix: C name `name`, options `rule.name`. Its constant is `name = 1`, or `rule-name` if another rule has this name or another value |
| `0 => x`, `0: x` | same, the C name is `k0` |
| `name: x`, `"a b" => x`, `-1 => x`, `300 => x`, or constants with these values | same, with larger handlers for this map. The C names are `name`, `a_b`, `k_1`, `k300`, and the options use `name`, `a-b`, `k_1`, `k300`. In a map, `name: x` is always the text `"name"`, also if there is a constant `name` |
| array, optional items at the end | structure. Optional items are by position: one can only be there if those before it are. An item without a name has the one of its rule, if there is only one, otherwise `v` and its index: `v0` |
| `[a: x, 1* y]` | same, and an array `y[max]` with its count `y_n` |
| `[? a: x, b: y]`, `[* x, ? y]`: optional or repeated items before others | same, with larger handlers for this array. The decoder takes an optional or repeated item if it fits. The compiler stops if it also accepts the item after it, unless the number of items is enough to know (a single optional item). Additional items are refused |
| `[* (a: x, ? b: y)]`, `* g` in an array | array of structures, and its count. The structure is `g_entry`, or has the name of the field and `_entry`. `max=` is on the field, the other options on `g.a`, or on `m.a` for a group without a name in `m` |
| `[+ (0, x // 1, y)]`, `+ (g // h)` | same, of structures with `type` and a union: as the items of an array below, if each alternative is a number from 0 to 254 and one item. Otherwise the first alternative that fits, as `a / b`, and an unknown one is refused. The names are those of the constants |
| `* int => any` in a map, `* any` at the end of an array | ignored: unknown content is always skipped |
| `1 => x, * tstr => y, * int => z`: other entries | `max=n` on `m.tstr`, or on `m.v1` from the index if the key is not a name: arrays `others`, `others2` of structures with `key` and `value`, and their counts `others_n`. `name=` changes the name. The map is then read twice. An entry whose key fits in none is ignored. If a list is full, another key of the same CBOR type is refused. `skip`: the entries are ignored. One of the two is needed, except for `any`. They have no names in the JSON |
| groups: `g`, `(a: x, b: y)`, `~structure` | their fields are in the structure |
| structure or choice inside a field | as a rule with the name of the rule and of the field: `m-a` for the field `a` of `m`. `m-a-entry`: value of a list |
| `pair<tstr, uint>` | as the rule `pair-tstr-uint` |
| `* (a: x // b: y)`, `* $$group` in a map | each alternative is there or not: `? a: x, ? b: y`. With `+` and nothing else in the map, it cannot be empty: the decoder also accepts an unknown key, but the encoder needs a known one. With other entries, this is not checked, with a warning |
| `/=`, `//=`, `$type`, `$$group` | added to the first definition. A `$$group` without definition is empty |
| `uint`, `.size`, ranges `a..b` and `a...b`, `1 / 2 / 3` without holes | smallest unsigned integer. A plain `uint` is a `uint64_t`, with a warning: see `type=` |
| range with a negative limit, `int` | smallest signed integer. `int` is limited to 32 bits, or to 64 with `type=i64` |
| `uint .le 100`, `(int .ge -5) .lt 5`, `.gt`, also for floats | as a range. `int .ge 0` is as `uint` |
| `uint .eq 5` | as `5` |
| `uint .ne 5`, `tstr .ne "a"` | as `uint` or `tstr`, this value is refused in both directions. For integers and strings |
| `uint .bits b` | unsigned integer, other bits are refused. The values of the `enum` are the numbers of the bits, as in the CDDL |
| `a .and b` | numbers or strings: both limits. `x .and ({ + any => any })`: the map `x`, which cannot be empty |
| `a .within b` | as `a`, which is already inside `b` if the CDDL is right |
| `"a" .cat "b"`, `.det`, `5 .plus 1`, `b64'AQI'` | the constant, calculated by the compiler |
| `#0`, `#1`, `#2`, `#3`, `#7.20` to `#7.23`, `#7.25` to `#7.27` | as `uint`, a negative `int`, `bstr`, `tstr`, `false`, `true`, `null`, `undefined`, `float16`, `float32`, `float64` |
| `tstr .regexp "a*"`, `.pcre`, `.abnf`, `bstr .abnfb` | as `tstr` or `bstr`, **not checked**, with a warning |
| `x .feature "f"` | as `x`. With `.feature without=f,g` in the options file: never there. An alternative, an optional field or a rule that needs it disappears |
| `? a: (0..9) .default 3` | as the option `default=3`, which wins. If it is not a number or bool of 32 bits: `has_a`, and the program has to use the value |
| `bool` | `bool` |
| `true` | `bool`, `false` is refused. `? field => true`: no `has_` flag, absent is `false` |
| choice of constants or numbers, also with holes, `&(red: 0, green: 5)`, `&group` | smallest integer, and an `enum` for constants, unless `-I` gives the header that has it |
| `5`, `"text"`, `h'0102'`, `false`, `null`, `bstr .size 0` | nothing: written by the encoder, checked by the decoder in its shortest form. Optional: only `has_field` |
| `#6.24(x)`, `bstr .cbor x` | as `x`. An optional empty list inside is the same as absent. No `null` nor `default` inside |
| `time`, `tdate`, `encoded-cbor`, `uri` and other tags of the prelude | same. `~time`: without the tag |
| `decfrac`, `bigfloat` | structure `decfrac_value` with `e10` (`e2`) and `m`, smaller with `decfrac-value.m type=i32`. The program computes the value. A mantissa of more than 64 bits is refused: define `decfrac` in the CDDL to have it |
| `integer`, `unsigned`, `bigint` | `type` and a union: a number, or the bytes of a larger one |
| `ta-uint16le`, `ta-float32le` and the other typed arrays of RFC 8746, or `#6.69(bstr)` | `struct ucddl_view` of the bytes, not aligned. With `max=n`: array of numbers, and its count `field_n`, for bytes and little endian. Optional: empty is the same as absent |
| `tstr`, `bstr`, with `.size` | `struct ucddl_view` |
| `? field` | `has_field`, or `p == NULL` for a view |
| `? g`, `? (a: x, b: y)` | their fields are in the structure, with one flag for all: `has_g`, or without a name `has_a`, from its first field that has no flag itself. The decoder refuses a part of them. Views and lists inside: only used if the flag is set. `? (a: x)` is `? a: x` |
| `? (a: x, ? b: y)`, `? (a: x, ? (b: y, c: z))` in a map | `has_a` for the group, and `b` as another optional field. `b` without the group is refused in both directions. No `default=` for `b`, and `.default` is a `has_b` flag. In an array, the same by position, if nothing is after the group |
| `? (t: 0, x // t: 1, y)` in a map | a choice, whose last alternative has none of them. It is also the one for a wrong content |
| `x / null` | same, for a field that is always present |
| `? a: x / null` | 2 flags: `has_a_group` if it is there, `has_a` if it is not null. For a view: `has_a` if it is there, NULL if it is null |
| `[* x]`, `[1*5 x]` | array, and its count `field_n`. Optional: empty is the same as absent |
| `{ * 1..8 => x }`, `{ * tstr => x }` | same, of structures with `key` and `value` |
| `{ * (int / tstr) => x }`, `{ * label => x }` | same, and `key` has `type` and a union. The options of an inline key are on `m-key.int` |
| `a / b` with different CBOR types | `type` (`enum ucbor_type`) and a union |
| `a / b` with the same CBOR type, `{ t: 0, x // t: 1, y }`, `{ c, (t: 0, x // t: 1, y) }` | `type` (0, 1...: see the comment in the `.h`) and a union. The fields `c` are in each structure. The decoder takes the first one that fits. The compiler stops if one also accepts the next ones: they need a field with different fixed values, or different tags, limits or required fields. Also if the `//` is in a group that the map uses |
| `bstr .cbor x / bstr .size 0` | `type` and a union: `x`, or nothing |
| `bstr .cborseq [a: x, * y]` | as `bstr .cbor`, without the header of the array |
| `{}`, `[]` | an empty structure, which C only has in GCC and Clang. The decoder ignores what is inside |
| `((0, a) // (1, null))` as items of an array | `type` and a union. Unknown type or wrong content: `UCDDL_UNKNOWN`, and the rest is decoded |
| `float16`, `float32`, `float16-32` | `float`. Written with 2 bytes for `float16`, otherwise 4. The decoder reads all sizes and rounds |
| `float64`, `float`, `float32-64`, `0.0..100.0`, `0.0...1.0` | `double`, with a warning if the CDDL does not fix the size: `type=f32` for a `float`, `type=f64` for no warning. With `type=f32`, the limits are rounded too |
| `1.5` | nothing, as the other fixed values. Only its shortest form is accepted |
| `number` | `type=f32` or `type=f64`: written as a float, read from a float or an integer. `type=i32` for example if there are no floats |

A **root** that is not a structure nor a choice, for example `#6.18(x)`, `bstr .cbor x`, `[* x]` or `uint`, is a structure with one field `value`. Its options are on the
rule: `keys root max=8`. If it is a choice of constants, it needs `name=`, because the `enum` has the name of the rule.

If the root is a **group**, `message = (a: x, b: y)`, its items follow each other without the header of an array (a CBOR sequence, as in EDHOC). The decoder needs the
exact length: an optional item at the end is there if there are bytes left.

### Recursive rules

```
node = { 0 => tstr, ? 1 => [* node] }         ;@ root
```
```c
struct abc_node {
	uint8_t k1_n;
	struct ucddl_view k0;
	const struct abc_node *k1[4];             // max=4
};

static uint64_t mem[64];
ucbor_dec_init(&dec, buf, len);
ucbor_dec_mem(&dec, mem, sizeof(mem), 3);   // at most 3 pointers one inside the other
```

- A structure cannot contain itself, so the compiler makes one pointer in each loop: to the first rule of the loop in the CDDL. The option `ptr` on a field puts it somewhere else.
- **Memory**: each structure behind a pointer takes its size, rounded up to 8 bytes, only if it is in the message. It must stay as long as the result. Nothing to free: use the
  buffer again for the next message.
- **Depth**: it limits the stack, 120 to 300 bytes for each pointer on Cortex-M0+ (calculated; 208 measured for a rule like `node`), and the time if a choice has to try several alternatives at each level.
- Too deep or not enough memory: the message is refused. Inside a choice of 2 items, it is `UCDDL_UNKNOWN`, as any wrong content.
- The encoder follows the pointers without a limit: its depth is that of the program's own structures.
- `raw` instead: no memory, and the program decodes each level when it needs it.
- A list that contains itself without a structure between (`l = [* l]`) has one, with the list as `value`. Its options are on the rule: `l max=4`.

### Not supported

Anything else stops the compiler, unless the field is `raw` or `skip`: optional items inside an optional group of an array that has others after it, `[* x] / null`, `.ne` for floats, `.and` of other types,
other simple values (`#7.30`). `.json`, `.b64u` and the others of RFC 9741, and `#6.<t>(x)`, are unknown to `cddlparser`: the whole CDDL is refused.

## Options

In the CDDL, as annotations, or in the options file. Every option works in both places, and **the file wins**.

```
conf = {                                     ;@ root
  ? conf-every  => 60..86400,                ;@ default=3600
  ? conf-inputs => [* input],                ;@ max=40
  ? conf-groups => { * 1..8 => [* input] },  ;@ max=8 value.max=40
}
conf-every = 0                               ;@ json=measureEvery
input = uint                                 ;@ type=u8
```

is the same as this file, `#` for comments:

```
conf                    root
conf.conf-every         default=3600 json=measureEvery
conf.conf-inputs        max=40
conf.conf-groups        max=8
conf.conf-groups.value  max=40
input                   type=u8
```

Alternatives written with `//` are the rules `event-v0`, `event-v1`... An option of `event.name`, or an annotation, is for the field `name` of each of
them, before that of its group. `event-v1.name` in the file is for one, and `event.event-v1 name=alarm` gives its name in the union.

- **Annotation**: `;@` at the end of the line of a rule, a constant or a field, also after a comment. For other tools it is a comment. On a constant,
  it applies to the fields that have this key.
- **Advice**: in the CDDL what is true for all the programs (`json`, `div`, `secret`, `default`), in the file what one program chooses to
  store. A CDDL used by a single program does not need a file: give `-` instead.
- **Groups and generic rules**: an option of `group.field` or `generic.field` applies wherever it is used, unless the structure has its own.
- **Between the two**, option by option: the file, then the field, then the field of the group, then the constant. One of `raw`, `skip`, `inline`, `cstr`, `ptr`, `bits`, `use` or `max` in the
  file replaces those of the CDDL: `use` goes back to the normal type.
- An option of the file without effect is an error. An annotation can be for another program.
- A limit of the protocol is not an option: write it in the CDDL (`.size`, range).

| Option | On | Meaning |
|---|---|---|
| `root` | rule | Not for a group nor a constant. Generates this rule and those it uses. `root=enc`, `root=dec`: for one direction only, the other one is then not linked. `root=enc` is required with `cstr` |
| `strict` | rule | Each optional field must have an option (not only `default` or those of the JSON), so that a new one is not forgotten |
| `use` | field | Nothing special, for `strict` |
| `name=t` | rule, field | C name |
| `type=u8` | rule, field | Smaller integer than the CDDL says: `u8`, `u16`, `u32`, `i8`, `i16`, `i32`. `i64`: only for `int` and `number`. `f32`, `f64`: for `number`, and for a float whose size is free. The decoder refuses a value that does not fit. `type=u64` accepts the `uint64_t` of a plain `uint`, without the warning |
| `default=n` | field | Value if the optional field is absent: no `has_` flag. The encoder leaves out a field that has it |
| `max=8` | list, typed array | Size of the C array, 255 at most for a list, 65535 bytes for a typed array |
| `bits=u64` | list of unsigned numbers | One integer instead of an array: bit n is set if n is in the list. `u8`, `u16`, `u32`, `u64`. The order is lost, and a number is written once |
| `raw` | field | `struct ucddl_view` of the encoded item, to read or write with `ucbor` |
| `skip` | field | Not in the structure. In an array, only at the end |
| `inline` | `bstr` | `uint8_t [n]` instead of a view, for a fixed size |
| `cstr` | `tstr` | `const char *`, NULL if absent. Encoder only |
| `ptr` | structure | Pointer to it, NULL if absent. The decoder puts it in the memory of `ucbor_dec_mem()`: smaller than the structure itself if it is rarely there |
| `append` | optional `[* rule]` of a map | Not in the structure: the encoder adds the items one by one, after the rest of the map, until the buffer is full (List item by item). The map and the rule of the items are `root=enc`. 8 lists per map at most |
| `stream` | `[* rule]` | Not in the structure: a `struct ucddl_view`, and the decoder reads the items one by one with the generated `_dec_begin()`, `_next()` and `_dec_end()` (List item by item). The map and the rule of the items are `root`, or `root=dec`. 8 lists per rule at most |
| `limits` | rule | A `#define` for each limit that the CDDL gives to its fields: `ABC_RADIO_RSSI_MIN` and `_MAX` for a range narrower than the C type, `_SIZE`, or `_SIZE_MIN` and `_SIZE_MAX` for a string |
| `soft` | optional structure in a map | A value that the decoder refuses does not refuse the message: the structure is as absent, and its `has_` flag, a `uint8_t`, is `UCDDL_REFUSED`. Decoder only, not in an optional group nor in a list |
| `json=name` | field, value of an enum | Name in the JSON |
| `div=100` | rule, field | The JSON has the value divided by this power of 10, 10^19 at most |
| `print=json` | root | With `--direct`: printers of the structure, any of `json`, `line`, `yaml`, `edn` (Direct code) |
| `secret` | rule, field | `"***"` in the JSON. The fields of an array with repeated items, or with optional ones before others, have no names there: the whole array is then `"***"`. Except for items at fixed places then a list, `[a: x, 1* y]`: only what is secret in them is `"***"`. Same for a root without names, for example `bstr .cbor x`: give its `_names` to `ucddl_print_json()`, NULL hides nothing |

**Typed arrays** are for many numbers of the same size: 100 values above 255 take 204 bytes instead of 302. Below 24, a list is as small. The compiler knows
their names, but other tools need the definition in the CDDL: `ta-uint16le = #6.69(bstr)`. The JSON has the bytes in hexadecimal. `float16` and
big endian arrays are only views.

`field.value` is the values of a list, `field.key` the keys. `raw` is also the way to handle long lists without storage, and to decode a part whose
errors must not refuse the rest.

**List item by item**: with `append` on `req.rows`, the encoder of a map has no C array for the list. The items come one at a time, from
the flash for example, and as many as fit are sent:

```c
struct ucddl_list l;

abc_req_enc_begin(&e, &req, &l);                // the rest of the map
while (next_row(&row) && abc_req_rows_add(&e, &l, &row))
	;                                           // false: no room for this one, which is not written
len = abc_req_enc_end(&e, &l) ? e.len : 0;      // count of the list and of the map
```

The key and the list are written with the first item: without any, the entry is absent. 255 items at most. A map with several lists
has an `_add()` for each: the items of a list come together, and the first item of another list closes it, so that `_add()` of a list
with items before is then false. The head of the list has 2
bytes until `_enc_end()`: an item that would end exactly at the end of the buffer is not added.

**List item by item, for the decoder**: with `stream` on `req.rows`, the structure has no C array for the list: a `struct ucddl_view`, and
no `max=` is needed. The items are read one at a time, in the same structure:

```c
struct abc_row    row;
struct ucddl_iter it;                             // one for each list with stream, in the order of the CDDL

if (!abc_req_dec_begin(&dec, &req, &it) || !ucbor_dec_done(&dec))
	...                                           // refused, or a number of items out of the CDDL
while (abc_req_rows_next(&dec, &it, &row))       // false: no more items, or one refused, as the others are then
	handle(&row);
if (!abc_req_dec_end(&dec, &it))                 // false: items left, or a refused one
	...
```

- The counts of the CDDL are checked (`[+ item]` cannot be empty), the items as they are with a C array: the same limits, the same refusal.
  There is no maximum: as many items as the message has.
- `_dec_end()` is false if a list is not read entirely: a program that stops before the end refuses the message.
- With `ucbor_dec_init_indef()`, the list can be of an indefinite length.
- The map and the rule of the items are `root`, or `root=dec`. 8 lists per rule at most. Not with `raw`, `max=` nor `append`: the one is for
  the decoder, the other for the encoder.
- The whole message is still in memory: it saves RAM, not the buffer of the decoder.

On Cortex-M0+, `-Os`, `--gc-sections` and newlib-nano, `examples/m0plus-size` builds a decoder of `history = { id, ? cmds: [* command] }` with a
C array (`max=8`) and with `stream`:

| | `max=8` | `stream` |
|---|---|---|
| Flash, tables | 2592 B | 2664 B |
| Flash, `--direct` | 1040 B | 1264 B |
| `struct dev_history` | 104 B | 18 B |

`stream` costs 52 B more flash with the tables and 220 B with `--direct`, where the decoder of the items is a function of its own: the iterator
is 12 bytes, and 24 more on the stack while an item is read. The structure is 86 B smaller, whatever the number of items.

## Another version of the CDDL

```
ucddl.py new.cddl new.options abc --diff old.cddl --diff-options old.options
```

Writes no C. For each root of both versions, in both directions: may a decoder of one version refuse what the encoder of the other
writes? Status 1 if so. Devices in the field keep the old version, so both directions count: the new messages read by old devices,
and the old ones read by new devices.

```
messages of the new version, read by a decoder of the other one: 2 problems
  reading.temp: int -400..1500 in the messages, int -400..1250 for the decoder
  command.cmd: uint 0..3 in the messages, uint 0..2 for the decoder
  without effect:
    reading.pressure: only in the messages: skipped by the decoder
```

- A problem: a wider range, a longer string, another type, a value added to an enum, a tag added or removed, `null` no longer taken, a
  field or item that the decoder needs and the message can be without, an alternative of a choice that the decoder does not have, a larger
  `max=` (or `stream` against `max=`), an item added in the middle of an array with optional items before others.
- Without effect: an optional field or item at the end added or removed, an unknown key, which is skipped.
- The options count, as they are the limits of the decoder: `max=`, `type=`, `stream`, `raw`, `skip`.
- Optional or repeated items before others are compared by their name: the decoder takes an item if it fits, and its compiler made sure that
  the next one does not. The entries of a map without a field, by the place of their list.
- Not compared, and said so: `raw` in the messages, items in another order. Rules are found by their name: a rule that was renamed is a
  root in one version only.

## Examples

```
cmake -B build examples && cmake --build build && build/hello/hello
cmake -B build-m0 -DCMAKE_TOOLCHAIN_FILE=arm-none-eabi.cmake examples/m0plus-size && cmake --build build-m0
```

| Example | Shows |
|---|---|
| `hello` | Encode, decode, and JSON with names: a map with integer keys, a view, `div` and `json` |
| `config` | An options file: `strict`, `default`, `max`, `type`, an enum, a list of entries, a `secret`, an unknown key skipped |
| `cose` | The CDDL of RFC 9052 as it is: COSE_Sign1, `raw` protected headers decoded apart, and the `Sig_structure` that the signature covers |
| `senml` | The CDDL of RFC 8428 as it is: its example read with the base values applied, options that leave out unused fields, a choice of values |
| `edhoc` | message_1 of RFC 9528: a group as root, so a CBOR sequence without an array header, and an optional item at the end |
| `tree` | A recursive rule: pointers, the memory and the depth of `ucbor_dec_mem()` |
| `stream` | Indefinite lengths of other encoders, `ucbor_definite()` for strings in chunks, and a stream written item by item |
| `secure` | Messages protected only on the links that need it, with the crypto of OSCORE (RFC 8613) in a smaller frame, without CoAP. Needs OpenSSL 3 on the computer |
| `m0plus-size` | What is linked on Cortex-M0+: the size of each function, for an encoder of one message and a decoder of another, with tables and with `--direct`, a list in a C array and read item by item, and the printers of `print=` |

## Tests

```
pip install cbor2 zcbor==0.9.3 pytest pytest-xdist
pytest -n auto tests      # on all cores
```

Also needs CMake and a C compiler for the PC. It runs everything, with `cbor2` and `zcbor` as other implementations. `msg.cddl` has each construct. `test_cose.py` uses the CDDL of RFC 9052
as it is, with messages of other programs, and `test_public.py` those of EDHOC (RFC 9528), SenML (RFC 8428) and SUIT (draft 34). `test_random.py` generates CDDL
files, with valid and wrong messages, also recursive. `SEED=7 COUNT=1000 pytest tests/test_random.py` for others.
`test_recursive.py`: memory and depth of recursive rules. `test_more.py`: controls of RFC 9165, and what is rarely in a CDDL.
`test_direct.py`: `--direct` against the tables, both in one program, on random CDDL, on the CDDL of `tests/` and of `test_random.py`, with definite
and indefinite lengths: same result, same structure, same bytes.
`test_append.py`: options `append` and `limits`, with the tables and `--direct`, for every size of buffer.
`test_stream.py`: option `stream`, against the same CDDL with `max=`, with the tables and `--direct`.
`test_diff.py`: `--diff`, one change of the CDDL or of the options at a time.
`test_package.py`: the Python package and its CMake package, a project built with it, with `find_package()` on the repository, and as a
submodule.

## Licence

[zlib](LICENSE): free for any use, also in closed products, and a binary needs no notice. The files that `ucddl.py` generates are not covered by it: they
belong to you, under the licence of your choice.

`tools/cddlparser` is under the [MIT License](tools/cddlparser/LICENSE). It is only used by the compiler: nothing of it is in the generated files.

In `tests`, the CDDL and messages of IETF documents are under the [Revised BSD License](tests/LICENSE-IETF). `cose.txt` comes from
<https://github.com/cose-wg/Examples>, in the public domain.
