/*
 * Copyright (c) 2026, Iscle. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Real hardware key provider for the NyquistOS P30 (MediaTek MT6765 / zaqe).
 *
 * This replaces hwkey_srv_fake_provider.c on real hardware. Instead of a
 * hard-coded key, every derivation is rooted in the device's hardware-unique
 * key (HUK). BL31 keeps the HUK in EL3 and hands it to the secure world on
 * demand through the MediaTek SiP fast SMC MT6765_SIP_TEE_GET_KEY
 * (0xc2000600), which only answers secure callers. The hwcrypto TA cannot
 * execute an SMC itself (it runs at S-EL0), so it asks the Trusty kernel smc
 * service to issue the SMC on its behalf; the kernel access policy
 * (generic-arm64/smc_service_access_policy.c) lets only this TA make only
 * that call, and only for the DEVICE key id.
 *
 * The 16-byte HUK is fetched once at start-up and HKDF-expanded into the
 * 256-bit device and shared root keys used by the key-derivation functions
 * below. The derivation scheme matches the hwkey service contract expected by
 * KeyMint, Gatekeeper and Secure Storage; only the root of trust differs from
 * the sample provider: it is the real per-device HUK, so keys are bound to the
 * hardware and are distinct on every unit.
 */

#define TLOG_TAG "hwkey_mtk_srv"

#include <assert.h>
#include <lk/compiler.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uapi/err.h>

#include <openssl/aes.h>
#include <openssl/cipher.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>

#include <interface/hwaes/hwaes.h>
#include <interface/hwkey/hwkey.h>
#include <interface/smc/smc.h>
#include <lib/smc/smc_ipc.h>
#include <lib/system_state/system_state.h>
#include <lib/tipc/tipc.h>
#include <lib/tipc/tipc_srv.h>
#include <trusty_log.h>

#include <hwcrypto_consts.h>
#include "hwkey_srv_priv.h"

#pragma message "Compiling MediaTek MT6765 real HWKEY provider"

/* 0 means unlimited number of connections */
#define HWKEY_MAX_NUM_CHANNELS 0

/*
 * MediaTek SiP SMC that returns the device key from BL31.
 *   x0 = MT6765_SIP_TEE_GET_KEY
 *   x1 = key id (MTK_TEE_KEY_DEVICE)
 *   x2 = byte offset into the key (multiple of 8)
 * Returns: x0 = total key size in bytes, x1..x3 = up to 24 key bytes at the
 * requested offset. The device key is 16 bytes, so a single call at offset 0
 * returns the whole key in x1 (bytes 0..7) and x2 (bytes 8..15).
 */
#define MT6765_SIP_TEE_GET_KEY 0xc2000600U
#define MTK_TEE_KEY_DEVICE 0U
#define MTK_DEVICE_KEY_SIZE 16U

/* Root keys derived from the HUK; valid only after hwkey_init_srv_provider(). */
#define ROOT_KEY_SIZE 32U
static uint8_t device_root_key[ROOT_KEY_SIZE];
static uint8_t shared_root_key[ROOT_KEY_SIZE];

/*
 * HKDF labels and salt used to expand the 128-bit HUK into the two 256-bit
 * root keys. The device and shared roots must never collide, so they use
 * distinct info strings.
 */
static const uint8_t huk_expand_salt[] = "nyquist.mt6765.huk.expand.v1";
static const uint8_t device_root_info[] = "nyquist.mt6765.device-root.v1";
static const uint8_t shared_root_info[] = "nyquist.mt6765.shared-root.v1";

/*
 * Rollback versions. This device has no hardware anti-rollback storage (the
 * RPMB key is unrecoverable), so there is a single fixed version: committed
 * equals running and never advances. Versioned key derivation therefore stays
 * stable across boots, and no rollback is enforced.
 */
#define MTK_RUNNING_ROLLBACK_VERSION 1
#define MTK_COMMITTED_ROLLBACK_VERSION 1

/*
 * fetch_device_key() - Read the 16-byte HUK from BL31 via the kernel smc
 * service.
 */
static int fetch_device_key(uint8_t key[MTK_DEVICE_KEY_SIZE]) {
    int rc;
    handle_t chan = INVALID_IPC_HANDLE;
    struct smc_msg msg;

    rc = tipc_connect(&chan, SMC_SERVICE_PORT);
    if (rc < 0) {
        TLOGE("failed (%d) to connect to %s\n", rc, SMC_SERVICE_PORT);
        return rc;
    }

    memset(&msg, 0, sizeof(msg));
    msg.params[0] = MT6765_SIP_TEE_GET_KEY;
    msg.params[1] = MTK_TEE_KEY_DEVICE;
    msg.params[2] = 0; /* offset */
    msg.params[3] = 0;

    rc = smc_send_request(chan, &msg);
    if (rc < 0) {
        TLOGE("failed (%d) to send device-key SMC request\n", rc);
        goto out;
    }

    memset(&msg, 0, sizeof(msg));
    rc = smc_read_response(chan, &msg);
    if (rc < 0) {
        TLOGE("failed (%d) to read device-key SMC response\n", rc);
        goto out;
    }

    if (msg.params[0] != MTK_DEVICE_KEY_SIZE) {
        TLOGE("unexpected device-key size %llu from BL31\n",
              (unsigned long long)msg.params[0]);
        rc = ERR_NOT_VALID;
        goto out;
    }

    /*
     * params[1] holds bytes 0..7 and params[2] bytes 8..15, in the same byte
     * order BL31 copied them (raw little-endian register words of the key
     * bytes), so a straight copy reproduces the key.
     */
    memcpy(key, &msg.params[1], 8);
    memcpy(key + 8, &msg.params[2], 8);
    rc = NO_ERROR;

out:
    /* Scrub the transient copy in the message before closing. */
    memset(&msg, 0, sizeof(msg));
    close(chan);
    return rc;
}

/*
 * init_root_keys() - Fetch the HUK and expand it into the device/shared roots.
 */
static int init_root_keys(void) {
    uint8_t huk[MTK_DEVICE_KEY_SIZE];
    int rc;
    int ret = ERR_GENERIC;

    rc = fetch_device_key(huk);
    if (rc < 0) {
        TLOGE("failed (%d) to fetch device key\n", rc);
        return rc;
    }

    if (!HKDF(device_root_key, sizeof(device_root_key), EVP_sha256(), huk,
              sizeof(huk), huk_expand_salt, sizeof(huk_expand_salt),
              device_root_info, sizeof(device_root_info))) {
        TLOGE("device root HKDF failed 0x%x\n", ERR_get_error());
        goto out;
    }

    if (!HKDF(shared_root_key, sizeof(shared_root_key), EVP_sha256(), huk,
              sizeof(huk), huk_expand_salt, sizeof(huk_expand_salt),
              shared_root_info, sizeof(shared_root_info))) {
        TLOGE("shared root HKDF failed 0x%x\n", ERR_get_error());
        goto out;
    }

    ret = NO_ERROR;

out:
    OPENSSL_cleanse(huk, sizeof(huk));
    if (ret != NO_ERROR) {
        OPENSSL_cleanse(device_root_key, sizeof(device_root_key));
        OPENSSL_cleanse(shared_root_key, sizeof(shared_root_key));
    }
    return ret;
}

/*
 * Derive key V1 - HMAC-SHA256 based key derivation from the device root key.
 */
uint32_t derive_key_v1(const uuid_t* uuid,
                       const uint8_t* ikm_data,
                       size_t ikm_len,
                       uint8_t* key_buf,
                       size_t key_len) {
    if (!ikm_len) {
        return HWKEY_ERR_BAD_LEN;
    }

    if (!HKDF(key_buf, key_len, EVP_sha256(), device_root_key,
              sizeof(device_root_key), (const uint8_t*)uuid, sizeof(uuid_t),
              ikm_data, ikm_len)) {
        TLOGE("HKDF failed 0x%x\n", ERR_get_error());
        memset(key_buf, 0, key_len);
        return HWKEY_ERR_GENERIC;
    }

    return HWKEY_NO_ERROR;
}

/*
 * Context labels for versioned key derivation.
 */
#define HWKEY_DERIVE_VERSIONED_CONTEXT_LABEL "DERIVE VERSIONED"
#define ROOT_OF_TRUST_DERIVE_CONTEXT_LABEL "TZOS"
#define HWKEY_DERIVE_VERSIONED_SALT "hwkey derive versioned salt"

static uint8_t context_buf[4096];

static uint32_t fill_context_buf(const void* src,
                                 size_t len,
                                 size_t* cur_position) {
    size_t new_position;
    if (len == 0) {
        return HWKEY_NO_ERROR;
    }
    if (__builtin_add_overflow(*cur_position, len, &new_position) ||
        new_position >= sizeof(context_buf)) {
        return HWKEY_ERR_BAD_LEN;
    }
    if (src == NULL) {
        memset(&context_buf[*cur_position], 0, len);
    } else {
        memcpy(&context_buf[*cur_position], src, len);
    }
    *cur_position = new_position;
    return HWKEY_NO_ERROR;
}

static uint32_t root_of_trust_derive_key(bool shared,
                                         uint32_t rollback_version_source,
                                         int32_t os_rollback_version,
                                         const uint8_t* hwkey_context,
                                         size_t hwkey_context_len,
                                         uint8_t* key_buf,
                                         size_t key_len) {
    size_t context_len = 0;
    int rc;
    const size_t root_of_trust_context_len =
            sizeof(ROOT_OF_TRUST_DERIVE_CONTEXT_LABEL) +
            sizeof(rollback_version_source) + sizeof(os_rollback_version);
    const uint8_t* secret_key;
    size_t secret_key_len;
    size_t total_len;

    if (__builtin_add_overflow(hwkey_context_len, root_of_trust_context_len,
                               &total_len) ||
        total_len >= sizeof(context_buf)) {
        return HWKEY_ERR_BAD_LEN;
    }
    memmove(&context_buf[root_of_trust_context_len], hwkey_context,
            hwkey_context_len);

    rc = fill_context_buf(ROOT_OF_TRUST_DERIVE_CONTEXT_LABEL,
                          sizeof(ROOT_OF_TRUST_DERIVE_CONTEXT_LABEL),
                          &context_len);
    if (rc) {
        return rc;
    }
    rc = fill_context_buf(&rollback_version_source,
                          sizeof(rollback_version_source), &context_len);
    if (rc) {
        return rc;
    }
    rc = fill_context_buf(&os_rollback_version, sizeof(os_rollback_version),
                          &context_len);
    if (rc) {
        return rc;
    }

    assert(root_of_trust_context_len == context_len);

    context_len += hwkey_context_len;

    if (shared) {
        secret_key = shared_root_key;
        secret_key_len = sizeof(shared_root_key);
    } else {
        secret_key = device_root_key;
        secret_key_len = sizeof(device_root_key);
    }

    if (!HKDF(key_buf, key_len, EVP_sha256(), secret_key, secret_key_len,
              (const uint8_t*)HWKEY_DERIVE_VERSIONED_SALT,
              sizeof(HWKEY_DERIVE_VERSIONED_SALT), context_buf, context_len)) {
        TLOGE("HKDF failed 0x%x\n", ERR_get_error());
        memset(key_buf, 0, key_len);
        return HWKEY_ERR_GENERIC;
    }
    return HWKEY_NO_ERROR;
}

int32_t get_current_os_rollback_version(uint32_t source) {
    switch (source) {
    case HWKEY_ROLLBACK_RUNNING_VERSION:
        return MTK_RUNNING_ROLLBACK_VERSION;

    case HWKEY_ROLLBACK_COMMITTED_VERSION:
        return MTK_COMMITTED_ROLLBACK_VERSION;

    default:
        TLOGE("Unknown rollback version source: %u\n", source);
        return ERR_NOT_VALID;
    }
}

uint32_t derive_key_versioned_v1(
        const uuid_t* uuid,
        bool shared,
        uint32_t rollback_version_source,
        int32_t rollback_versions[HWKEY_ROLLBACK_VERSION_INDEX_COUNT],
        const uint8_t* user_context,
        size_t user_context_len,
        uint8_t* key_buf,
        size_t key_len) {
    size_t context_len = 0;
    int i;
    uint32_t rc = HWKEY_NO_ERROR;
    int32_t os_rollback_version =
            rollback_versions[HWKEY_ROLLBACK_VERSION_OS_INDEX];
    int32_t os_rollback_version_current =
            get_current_os_rollback_version(rollback_version_source);

    if (os_rollback_version_current < 0) {
        rc = HWKEY_ERR_NOT_VALID;
        goto err;
    }

    if (os_rollback_version > os_rollback_version_current) {
        TLOGE("Requested rollback version too new: %u\n", os_rollback_version);
        rc = HWKEY_ERR_NOT_FOUND;
        goto err;
    }

    if (key_len == 0) {
        rc = HWKEY_NO_ERROR;
        goto err;
    }

    if (!key_buf || !user_context || user_context_len == 0) {
        rc = HWKEY_ERR_NOT_VALID;
        goto err;
    }

    rc = fill_context_buf(HWKEY_DERIVE_VERSIONED_CONTEXT_LABEL,
                          sizeof(HWKEY_DERIVE_VERSIONED_CONTEXT_LABEL),
                          &context_len);
    if (rc) {
        goto err;
    }
    rc = fill_context_buf(uuid, sizeof(*uuid), &context_len);
    if (rc) {
        goto err;
    }
    for (i = 0; i < HWKEY_ROLLBACK_VERSION_SUPPORTED_COUNT; ++i) {
        if (i == HWKEY_ROLLBACK_VERSION_OS_INDEX) {
            continue;
        }
        rc = fill_context_buf(&rollback_versions[i], sizeof(*rollback_versions),
                              &context_len);
        if (rc) {
            goto err;
        }
    }
    if (HWKEY_ROLLBACK_VERSION_SUPPORTED_COUNT <
        HWKEY_ROLLBACK_VERSION_INDEX_COUNT) {
        rc = fill_context_buf(NULL,
                              sizeof(*rollback_versions) *
                                      (HWKEY_ROLLBACK_VERSION_INDEX_COUNT -
                                       HWKEY_ROLLBACK_VERSION_SUPPORTED_COUNT),
                              &context_len);
        if (rc) {
            goto err;
        }
    }
    rc = fill_context_buf(user_context, user_context_len, &context_len);
    if (rc) {
        goto err;
    }

    rc = root_of_trust_derive_key(shared, rollback_version_source,
                                  os_rollback_version, context_buf, context_len,
                                  key_buf, key_len);
    if (rc) {
        goto err;
    }

err:
    memset(context_buf, 0, sizeof(context_buf));
    return rc;
}

/*
 * RPMB secure-storage authentication key.
 *
 * This device runs file-backed secure storage, so the storage TA does not use
 * this key. The slot is kept for parity with the hwkey contract and still
 * derives from the real device key, so it is valid if ever requested.
 */
#define RPMB_SS_AUTH_KEY_SIZE 32
#define RPMB_SS_AUTH_KEY_ID "com.android.trusty.storage_auth.rpmb"

static const uuid_t ss_uuid = SECURE_STORAGE_SERVER_APP_UUID;

static uint8_t rpmb_salt[RPMB_SS_AUTH_KEY_SIZE] = {
        0x42, 0x18, 0xa9, 0xf2, 0xf6, 0xb1, 0xf5, 0x35, 0x06, 0x37, 0x9f,
        0xba, 0xcc, 0x1a, 0xc9, 0x36, 0xf4, 0x83, 0x04, 0xd4, 0xf1, 0x65,
        0x91, 0x32, 0xa6, 0xae, 0xda, 0x27, 0x4d, 0x21, 0xdb, 0x40};

static uint32_t get_rpmb_ss_auth_key(const struct hwkey_keyslot* slot,
                                     uint8_t* kbuf,
                                     size_t kbuf_len,
                                     size_t* klen) {
    int rc;
    int out_len;
    EVP_CIPHER_CTX evp;

    assert(kbuf);
    assert(klen);

    EVP_CIPHER_CTX_init(&evp);

    rc = EVP_EncryptInit_ex(&evp, EVP_aes_256_cbc(), NULL, device_root_key,
                            NULL);
    if (!rc)
        goto evp_err;

    rc = EVP_CIPHER_CTX_set_padding(&evp, 0);
    if (!rc)
        goto evp_err;

    size_t min_kbuf_len =
            RPMB_SS_AUTH_KEY_SIZE + EVP_CIPHER_CTX_key_length(&evp);
    if (kbuf_len < min_kbuf_len) {
        TLOGE("buffer too small: (%zd vs. %zd )\n", kbuf_len, min_kbuf_len);
        goto other_err;
    }

    rc = EVP_EncryptUpdate(&evp, kbuf, &out_len, rpmb_salt, sizeof(rpmb_salt));
    if (!rc)
        goto evp_err;

    if ((size_t)out_len != RPMB_SS_AUTH_KEY_SIZE) {
        TLOGE("output length mismatch (%zd vs %zd)\n", (size_t)out_len,
              sizeof(rpmb_salt));
        goto other_err;
    }

    rc = EVP_EncryptFinal_ex(&evp, NULL, &out_len);
    if (!rc)
        goto evp_err;

    *klen = RPMB_SS_AUTH_KEY_SIZE;

    EVP_CIPHER_CTX_cleanup(&evp);
    return HWKEY_NO_ERROR;

evp_err:
    TLOGE("EVP err 0x%x\n", ERR_get_error());
other_err:
    EVP_CIPHER_CTX_cleanup(&evp);
    return HWKEY_ERR_GENERIC;
}

/*
 * Keymint key agreement key (KAK).
 */
#define KM_KAK_SIZE 32
#define KM_KAK_ID "com.android.trusty.keymint.kak"

static const uuid_t km_uuid = KM_APP_UUID;
static const uuid_t km_rust_uuid = KM_RUST_APP_UUID;
static const uuid_t hwcryptohal_rust_uuid = HWCRYPTOHAL_RUST_APP_UUID;

static uint8_t kak_salt[KM_KAK_SIZE] = {
        0x70, 0xc4, 0x7c, 0xfa, 0x2c, 0xb1, 0xee, 0xdc, 0xa5, 0xdf, 0xbc,
        0x8d, 0xd4, 0xf7, 0x0d, 0x42, 0x93, 0x3b, 0x7f, 0x7b, 0xc2, 0x9e,
        0x6d, 0xa5, 0xb2, 0x92, 0x7a, 0x21, 0x8e, 0xc9, 0xe6, 0x9a,
};

static uint32_t get_km_kak_key(const struct hwkey_keyslot* slot,
                               uint8_t* kbuf,
                               size_t kbuf_len,
                               size_t* klen) {
    assert(kbuf);
    assert(klen);

    if (kbuf_len < KM_KAK_SIZE) {
        return HWKEY_ERR_BAD_LEN;
    }
    *klen = KM_KAK_SIZE;

    return derive_key_v1(slot->uuid, kak_salt, KM_KAK_SIZE, kbuf, *klen);
}

static const uuid_t hwaes_uuid = SAMPLE_HWAES_APP_UUID;
static const uuid_t gatekeeper_uuid = GATEKEEPER_APP_UUID;
static const uuid_t hwbcc_uuid = SAMPLE_HWBCC_APP_UUID;
static const uuid_t hwbcc_unittest_uuid = HWBCC_UNITTEST_APP_UUID;
static const uuid_t hwcrypto_unittest_uuid = HWCRYPTO_UNITTEST_APP_UUID;
static const uuid_t hwcrypto_unittest_rust_uuid =
        HWCRYPTO_UNITTEST_RUST_APP_UUID;

/* Clients that are allowed to connect to this service */
static const uuid_t* allowed_clients[] = {
        /* Secure storage: derives its filesystem keys. */
        &ss_uuid,
        /* KeyMint: derives keys and reads the KAK slot. */
        &km_uuid,
        &km_rust_uuid,
        &hwcryptohal_rust_uuid,
        /* hwaes: uses derived keys. */
        &hwaes_uuid,
        /* Gatekeeper: derives keys. */
        &gatekeeper_uuid,
        /* hwbcc: derives keys. */
        &hwbcc_uuid,
        &hwbcc_unittest_uuid,
        /* hwcrypto unit tests: derive keys. */
        &hwcrypto_unittest_uuid,
        &hwcrypto_unittest_rust_uuid,
};

/*
 * List of key slots that the hwkey service supports.
 */
static const struct hwkey_keyslot _keys[] = {
        {
                .uuid = &ss_uuid,
                .key_id = RPMB_SS_AUTH_KEY_ID,
                .handler = get_rpmb_ss_auth_key,
        },
        {
                .uuid = &km_uuid,
                .key_id = KM_KAK_ID,
                .handler = get_km_kak_key,
        },
        {
                .uuid = &km_rust_uuid,
                .key_id = KM_KAK_ID,
                .handler = get_km_kak_key,
        },
        {
                .uuid = &hwcryptohal_rust_uuid,
                .key_id = KM_KAK_ID,
                .handler = get_km_kak_key,
        },
};

static int hwkey_start_service(struct tipc_hset* hset) {
    TLOGD("Start HWKEY service\n");

    static struct tipc_port_acl acl = {
            .flags = IPC_PORT_ALLOW_TA_CONNECT,
            .uuid_num = countof(allowed_clients),
            .uuids = allowed_clients,
    };

    static struct tipc_port port = {
            .name = HWKEY_PORT,
            .msg_max_size = HWKEY_MAX_MSG_SIZE,
            .msg_queue_len = 1,
            .acl = &acl,
    };

    static struct tipc_srv_ops ops = {
            .on_message = hwkey_chan_handle_msg,
            .on_connect = hwkey_chan_ctx_create,
            .on_channel_cleanup = hwkey_chan_ctx_close,
    };

    return tipc_add_service(hset, &port, 1, HWKEY_MAX_NUM_CHANNELS, &ops);
}

/*
 * Initialize the MediaTek HWKEY service provider.
 */
int hwkey_init_srv_provider(struct tipc_hset* hset) {
    int rc;

    TLOGI("Init MediaTek MT6765 HWKEY service provider\n");

    rc = init_root_keys();
    if (rc != NO_ERROR) {
        TLOGE("failed (%d) to initialize device root keys; the device key is "
              "required for secure services\n",
              rc);
        return rc;
    }

    /* install key handlers */
    hwkey_install_keys(_keys, countof(_keys));

    /* start service */
    rc = hwkey_start_service(hset);
    if (rc != NO_ERROR) {
        TLOGE("failed (%d) to start HWKEY service\n", rc);
    }

    return rc;
}
