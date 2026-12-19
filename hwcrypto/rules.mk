#
# Copyright (C) 2016 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

LOCAL_DIR := $(GET_LOCAL_DIR)

MODULE := $(LOCAL_DIR)

MANIFEST := $(LOCAL_DIR)/manifest.json

MODULE_CONSTANTS := $(LOCAL_DIR)/hwcrypto_consts.json

MODULE_INCLUDES := $(LOCAL_DIR)/include

MODULE_SRCS := \
	$(LOCAL_DIR)/main.c \
	$(LOCAL_DIR)/hwkey_srv.c \

ifeq (true,$(call TOBOOL,$(WITH_FAKE_HWKEY)))
MODULE_SRCS += $(LOCAL_DIR)/hwkey_srv_fake_provider.c
else
# Real MediaTek MT6765 provider: roots key derivation in the BL31 device key,
# fetched through the kernel smc service (needs lib/smc).
MODULE_SRCS += $(LOCAL_DIR)/hwkey_srv_mtk_provider.c
MTK_HWKEY_PROVIDER := true
endif

MODULE_LIBRARY_DEPS := \
	external/boringssl \
	trusty/user/base/interface/hwaes \
	trusty/user/base/interface/hwkey \
	trusty/user/base/lib/libc-trusty \
	trusty/user/base/lib/rng \
	trusty/user/base/lib/system_state \
	trusty/user/base/lib/tipc \

ifeq (true,$(call TOBOOL,$(MTK_HWKEY_PROVIDER)))
MODULE_LIBRARY_DEPS += \
	trusty/user/base/lib/smc \

endif

ifneq ($(APPLOADER_SIGN_PUBLIC_KEY_0_FILE),)
MODULE_COMPILEFLAGS += \
	-DAPPLOADER_SIGN_PUBLIC_KEY_0_FILE=\"$(APPLOADER_SIGN_PUBLIC_KEY_0_FILE)\"
ifeq (true,$(call TOBOOL,$(APPLOADER_SIGN_KEY_0_UNLOCKED_ONLY)))
MODULE_COMPILEFLAGS += \
	-DAPPLOADER_SIGN_KEY_0_UNLOCKED_ONLY=1
endif
endif

ifneq ($(APPLOADER_SIGN_PUBLIC_KEY_1_FILE),)
MODULE_COMPILEFLAGS += \
	-DAPPLOADER_SIGN_PUBLIC_KEY_1_FILE=\"$(APPLOADER_SIGN_PUBLIC_KEY_1_FILE)\"
ifeq (true,$(call TOBOOL,$(APPLOADER_SIGN_KEY_1_UNLOCKED_ONLY)))
MODULE_COMPILEFLAGS += \
	-DAPPLOADER_SIGN_KEY_1_UNLOCKED_ONLY=1
endif
endif

ifneq ($(APPLOADER_ENCRYPT_KEY_0_FILE),)
MODULE_COMPILEFLAGS += \
	-DAPPLOADER_ENCRYPT_KEY_0_FILE=\"$(APPLOADER_ENCRYPT_KEY_0_FILE)\"
endif

ifneq ($(APPLOADER_ENCRYPT_KEY_1_FILE),)
MODULE_COMPILEFLAGS += \
	-DAPPLOADER_ENCRYPT_KEY_1_FILE=\"$(APPLOADER_ENCRYPT_KEY_1_FILE)\"
endif

ifeq (true,$(call TOBOOL,$(WITH_FAKE_KEYBOX)))
MODULE_DEFINES += WITH_FAKE_KEYBOX
include $(LOCAL_DIR)/keybox/rules.mk
endif

include make/trusted_app.mk
