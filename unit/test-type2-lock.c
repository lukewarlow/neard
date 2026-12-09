/* SPDX-License-Identifier: GPL-2.0-only */

#include <glib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <near/adapter.h>
#include <near/tag.h>
#include "../plugins/nfctype2.c"

/* Simulated memory and synchronous transport; no NFC hardware is used. */
static uint8_t pages[256][4];
static uint8_t version[8];
static unsigned int writes;
static int result;
static bool read_only;
static bool ignore_dynamic;
static int adapter_tag;
static uint8_t dynamic_page;
void near_error(const char *format, ...)
{
}

void near_debug(const char *format, ...)
{
}

struct near_tag *near_tag_get_tag(uint32_t a, uint32_t t)
{
	return (struct near_tag *)&adapter_tag;
}
enum near_tag_sub_type near_tag_get_subtype(uint32_t a, uint32_t t)
{
	return NEAR_TAG_NFC_T2_MIFARE_ULTRALIGHT;
}

uint8_t *near_tag_get_data(struct near_tag *tag, size_t *length)
{
	*length = pages[3][2] * 8;
	return pages[4];
}

void near_tag_set_ro(struct near_tag *tag, bool ro)
{
	read_only = ro;
}

int near_adapter_send(uint32_t idx, uint8_t *buf, size_t len,
					   near_recv cb, void *data, near_release release)
{
	uint8_t response[17] = {0};
	switch (buf[0]) {
	case CMD_GET_VERSION:
		g_assert_cmpuint(len, ==, 1);
		memcpy(response + 1, version, 8);
		return cb(response, 9, data);
	case CMD_READ:
		g_assert_cmpuint(len, ==, 2);
		memcpy(response + 1, pages[buf[1]], 16);
		return cb(response, 17, data);
	case CMD_WRITE:
		g_assert_cmpuint(len, ==, 6);
		g_assert_true(buf[1] == 2 || buf[1] == 3 || buf[1] == dynamic_page);
		++writes;
		if (!(ignore_dynamic && buf[1] == dynamic_page)) {
			for (int i = 0; i < 4; ++i)
				pages[buf[1]][i] |= buf[i+2];
		}
		return cb(response, 1, data);
	default:
		g_assert_not_reached();
	}
}

static void done(uint32_t a, uint32_t t, int status)
{
	result = status;
}

static void reset(uint8_t v, uint8_t cc, uint8_t dyn)
{
	memset(pages, 0, sizeof(pages));
	memcpy(version, (uint8_t[]){0,4,4,2,1,0,v,3},8);
	memcpy(pages[3], (uint8_t[]){0xe1,0x10,cc,0},4);
	dynamic_page = dyn;
	writes = 0;
	read_only = false;
	ignore_dynamic = false;
	result = 999;
}

int main(void)
{
	for (unsigned int i = 0; i < G_N_ELEMENTS(t2_lock_layouts); ++i) {
		const struct t2_lock_layout *l = &t2_lock_layouts[i];
		reset(l->version_size, l->cc_size, l->page);
		nfctype2_make_read_only(0, 0, done);
		g_assert_cmpint(result, ==, 0);
		g_assert_true(read_only);
		g_assert_cmpuint(writes, ==, 3);
		g_assert_cmpuint(pages[3][3], ==, 15);
		g_assert_cmpuint(pages[2][2], ==, 0xf8);
		g_assert_cmpuint(pages[2][3], ==, 0xff);
		g_assert_true(t2_lock_bits_set(pages[l->page], l->mask));
		nfctype2_make_read_only(0, 0, done);
		g_assert_cmpint(result, ==, 0);
		g_assert_cmpuint(writes, ==, 3);
	}
	/* A 48-byte static tag does not need a GET_VERSION command. */
	reset(0x99, 0x06, 0);
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, 0);
	g_assert_cmpuint(writes, ==, 2);
	g_assert_true(read_only);

	/* The NTAG213-compatible standard layout needs no version opcode. */
	reset(0x99, 0x12, 0x28);
	pages[4][0] = 3;
	pages[0x28][3] = 0xbd;
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, 0);
	g_assert_cmpuint(writes, ==, 3);

	/* An unfamiliar lock-page layout must not be modified. */
	reset(0x99, 0x12, 0x28);
	pages[4][0] = 3;
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, -EOPNOTSUPP);
	g_assert_cmpuint(writes, ==, 0);

	/* Explicit matching Lock Control TLV is also accepted. */
	reset(0x99, 0x12, 0x28);
	memcpy(pages[4], (uint8_t[]){1, 3, 0xa0, 0x0c}, 4);
	pages[5][0] = 0x34;
	pages[5][1] = 3;
	pages[0x28][3] = 0xbd;
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, 0);
	g_assert_cmpuint(writes, ==, 3);

	reset(0x99, 0x12, 0x28);
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, -EOPNOTSUPP);
	g_assert_cmpuint(writes, ==, 0);
	reset(0x0f, 0x12, 0x28);
	ignore_dynamic = true;
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, -EIO);
	g_assert_cmpuint(writes, ==, 1);
	g_assert_false(read_only);
	reset(0x0f, 0x12, 0x28);
	pages[0x28][2] = 1;
	nfctype2_make_read_only(0, 0, done);
	g_assert_cmpint(result, ==, -EACCES);
	g_assert_cmpuint(writes, ==, 0);
	g_print("All mock Type 2 lock tests passed\n");
}
