// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Red Hat, Inc.
 */

/*\
 * [Description]
 *
 * Regression test for CVE-2026-63824, a heap overflow in
 * keyctl_pkey_params_get_2().
 *
 * The kernel allocated the output buffer using the caller-provided out_len
 * instead of the cryptographic primitive's maximum output size, allowing an
 * RSA-2048 operation to write 256 bytes past the end of a smaller buffer.
 *
 * Requires root (CAP_SYS_MODULE) to load the ``x509_key_parser`` module.
 *
 * [Algorithm]
 *
 * - load an RSA-2048 X.509 certificate key and generate reference ciphertext
 * - call KEYCTL_PKEY_ENCRYPT with small but legal out_len values (0, 1, 8,
 *   64, 128, 192, 255 bytes)
 * - verify each operation returns the full result length
 * - check kernel taint flags after every operation to detect heap corruption
 *
 * Reliable detection depends on KASAN or CONFIG_SLUB_DEBUG.
 * The overflow doesn't change syscall return values,
 * so TAINT_BAD_PAGE is used to detect corruption.
 *
 * Fixed by:
 *
 *  cb481e59ea6c ("KEYS: fix overflow in keyctl_pkey_params_get_2()")
 */

#include "keyctl_common.h"
#include "keyctl_pkey_data.h"
#include "tst_module.h"

static const unsigned char plaintext[] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

#define PLAINTEXT_SIZE	((uint32_t)sizeof(plaintext))

#define RSA_SIZE	256
static unsigned char out_buf[RSA_SIZE];
static unsigned char ref_ct[RSA_SIZE];

static key_serial_t cert_key;
static struct keyctl_pkey_params *params;

static const uint32_t small_out_lens[] = { 0, 1, 8, 64, 128, 192, RSA_SIZE - 1 };

static void set_params(key_serial_t key, uint32_t in_len, uint32_t out_len)
{
	memset(params, 0, sizeof(*params));
	params->key_id = key;
	params->in_len = in_len;
	params->out_len = out_len;
}

static void setup(void)
{
	SAFE_KEYCTL(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);

	tst_modprobe("x509_key_parser", NULL);

	cert_key = add_asymmetric_key_or_tconf("cert", rsa2048_cert,
					       sizeof(rsa2048_cert),
					       "CONFIG_X509_CERTIFICATE_PARSER");

	set_params(cert_key, PLAINTEXT_SIZE, RSA_SIZE);
	TEST(keyctl(KEYCTL_PKEY_ENCRYPT, (unsigned long)params,
		    (unsigned long)"enc=pkcs1",
		    (unsigned long)plaintext, (unsigned long)ref_ct));
	if (TST_RET != RSA_SIZE)
		tst_brk(TBROK | TTERRNO, "reference encrypt returned %ld", TST_RET);
}

static void run(unsigned int n)
{
	uint32_t len = small_out_lens[n];

	memset(out_buf, 0, sizeof(out_buf));

	set_params(cert_key, PLAINTEXT_SIZE, len);
	TST_EXP_VAL(keyctl(KEYCTL_PKEY_ENCRYPT,
			   (unsigned long)params,
			   (unsigned long)"enc=pkcs1",
			   (unsigned long)plaintext,
			   (unsigned long)out_buf),
		    RSA_SIZE,
		    "KEYCTL_PKEY_ENCRYPT with out_len=%u", len);

	if (tst_taint_check())
		tst_brk(TFAIL, "Kernel tainted, exiting test");
}

static struct tst_test test = {
	.setup = setup,
	.test = run,
	.tcnt = ARRAY_SIZE(small_out_lens),
	.min_kver = "4.20",
	.needs_root = 1,
	.taint_check = TST_TAINT_B | TST_TAINT_W | TST_TAINT_D,
	.needs_kconfigs = (const char *[]) {
		"CONFIG_KEYS=y",
		"CONFIG_ASYMMETRIC_KEY_TYPE=y",
		"CONFIG_X509_CERTIFICATE_PARSER",
		"CONFIG_CRYPTO_RSA",
		NULL
	},
	.bufs = (struct tst_buffers []) {
		{&params, .size = sizeof(*params)},
		{},
	},
	.tags = (const struct tst_tag[]) {
		{"CVE", "2026-63824"},
		{"linux-git", "cb481e59ea6c"},
		{}
	}
};
