/*
 * remicrfp - ChromeOS EC Fingerprint Match-on-Chip driver for libfprint
 *
 * Copyright (C) 2026 Remik1r3n <remik1r3n@outlook.com>
 *
 * Incorporates protocol knowledge and community findings from the
 * libfprint crfpmoc effort (Abhinav Baid, Felix Niederer, Michael Evans,
 * Marco Trevisan, acd407, and MR !512 contributors).
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#pragma once

#include <config.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifndef HAVE_UDEV
#error "remicrfp requires udev"
#endif

#include "drivers_api.h"

G_DECLARE_FINAL_TYPE (FpiDeviceRemiCrfp, fpi_device_remicrfp, FPI, DEVICE_REMICRFP, FpDevice)

#ifndef BIT
#define BIT(nr) (1UL << (nr))
#endif

#define REMICRFP_DRIVER_FULLNAME "ChromeOS EC Fingerprint Match-on-Chip (remicrfp)"
#define REMICRFP_NR_ENROLL_STAGES 5

/* ChromeOS EC host commands */
#define REMICRFP_EC_CMD_GET_PROTOCOL_INFO 0x000B
#define REMICRFP_EC_CMD_FP_MODE           0x0402
#define REMICRFP_EC_CMD_FP_INFO           0x0403
#define REMICRFP_EC_CMD_FP_FRAME          0x0404
#define REMICRFP_EC_CMD_FP_TEMPLATE       0x0405
#define REMICRFP_EC_CMD_FP_CONTEXT        0x0406
#define REMICRFP_EC_CMD_FP_STATS          0x0407
#define REMICRFP_EC_CMD_FP_SEED           0x0408
#define REMICRFP_EC_CMD_FP_ENC_STATUS     0x0409

/* FP_MODE flags */
#define REMICRFP_FP_MODE_DEEPSLEEP      BIT (0)
#define REMICRFP_FP_MODE_FINGER_DOWN    BIT (1)
#define REMICRFP_FP_MODE_FINGER_UP      BIT (2)
#define REMICRFP_FP_MODE_CAPTURE        BIT (3)
#define REMICRFP_FP_MODE_ENROLL_SESSION BIT (4)
#define REMICRFP_FP_MODE_ENROLL_IMAGE   BIT (5)
#define REMICRFP_FP_MODE_MATCH          BIT (6)
#define REMICRFP_FP_MODE_RESET_SENSOR   BIT (7)
#define REMICRFP_FP_MODE_DONT_CHANGE    BIT (31)

/* FP_STATS flags */
#define REMICRFP_FPSTATS_CAPTURE_INV  BIT (0)
#define REMICRFP_FPSTATS_MATCHING_INV BIT (1)

/* FP_ENC_STATUS flags */
#define REMICRFP_FP_ENC_STATUS_SEED_SET BIT (0)

/* Template & encryption parameters */
#define REMICRFP_FP_TEMPLATE_FORMAT_VERSION 4
#define REMICRFP_FP_TEMPLATE_COMMIT         0x80000000
#define REMICRFP_FP_CONTEXT_USERID_BYTES    32
#define REMICRFP_FP_CONTEXT_USERID_WORDS    (REMICRFP_FP_CONTEXT_USERID_BYTES / sizeof (guint32))
#define REMICRFP_FP_CONTEXT_TPM_BYTES       32

/* Deterministic test keys used only in umockdev emulation mode */
#define REMICRFP_EMUL_SEED    "seedseedseedseedseedseedseedseed"
#define REMICRFP_EMUL_CONTEXT "ctxctxctxctxctxctxctxctxctxctxct"

/* FP_FRAME buffer index encoding */
#define REMICRFP_FP_FRAME_INDEX_SHIFT    28
#define REMICRFP_FP_FRAME_INDEX_TEMPLATE 1

/* Fixed upper bound for EC_CMD_FP_INFO v2/v3 frame parameter arrays */
#define REMICRFP_FP_MAX_CAPTURE_TYPES 10

/* Upper bound for chunked transfers (matches EC proto2 max param size) */
#define REMICRFP_EC_MAX_PARAM_SIZE 0xfc

/* MKBP event constants */
#define REMICRFP_EC_MKBP_HAS_MORE_EVENTS_SHIFT 7
#define REMICRFP_EC_MKBP_HAS_MORE_EVENTS       BIT (REMICRFP_EC_MKBP_HAS_MORE_EVENTS_SHIFT)
#define REMICRFP_EC_MKBP_EVENT_TYPE_MASK       (BIT (REMICRFP_EC_MKBP_HAS_MORE_EVENTS_SHIFT) - 1)
#define REMICRFP_EC_MKBP_EVENT_FINGERPRINT     5

/* Fingerprint MKBP event bitmap decoding */
#define REMICRFP_EC_MKBP_FP_ERRCODE(fpe)         ((fpe) & 0x0000000F)
#define REMICRFP_EC_MKBP_FP_ENROLL_PROGRESS(fpe) (((fpe) & 0x00000FF0) >> 4)
#define REMICRFP_EC_MKBP_FP_ENROLL               BIT (27)
#define REMICRFP_EC_MKBP_FP_MATCH                BIT (28)
#define REMICRFP_EC_MKBP_FP_FINGER_DOWN          BIT (29)
#define REMICRFP_EC_MKBP_FP_FINGER_UP            BIT (30)
#define REMICRFP_EC_MKBP_FP_IMAGE_READY          BIT (31)

#define REMICRFP_EC_MKBP_FP_ERR_ENROLL_OK           0
#define REMICRFP_EC_MKBP_FP_ERR_ENROLL_LOW_QUALITY  1
#define REMICRFP_EC_MKBP_FP_ERR_ENROLL_IMMOBILE     2
#define REMICRFP_EC_MKBP_FP_ERR_ENROLL_LOW_COVERAGE 3
#define REMICRFP_EC_MKBP_FP_ERR_ENROLL_INTERNAL     5

/* cros_ec chardev v2 ioctls */
#define REMICRFP_CROS_EC_DEV_IOC_V2 0xEC
#define REMICRFP_CROS_EC_DEV_IOCXCMD_V2 \
  _IOWR (REMICRFP_CROS_EC_DEV_IOC_V2, 0, struct remicrfp_cros_ec_command_v2)
#define REMICRFP_CROS_EC_DEV_IOCEVENTMASK_V2 \
  _IO (REMICRFP_CROS_EC_DEV_IOC_V2, 2)

enum remicrfp_ec_status {
  EC_RES_SUCCESS = 0,
  EC_RES_INVALID_COMMAND = 1,
  EC_RES_ERROR = 2,
  EC_RES_INVALID_PARAM = 3,
  EC_RES_ACCESS_DENIED = 4,
  EC_RES_INVALID_RESPONSE = 5,
  EC_RES_INVALID_VERSION = 6,
  EC_RES_INVALID_CHECKSUM = 7,
  EC_RES_IN_PROGRESS = 8,
  EC_RES_UNAVAILABLE = 9,
  EC_RES_TIMEOUT = 10,
  EC_RES_OVERFLOW = 11,
  EC_RES_INVALID_HEADER = 12,
  EC_RES_REQUEST_TRUNCATED = 13,
  EC_RES_RESPONSE_TOO_BIG = 14,
  EC_RES_BUS_ERROR = 15,
  EC_RES_BUSY = 16,
  EC_RES_INVALID_HEADER_VERSION = 17,
  EC_RES_INVALID_HEADER_CRC = 18,
  EC_RES_INVALID_DATA_CRC = 19,
  EC_RES_DUP_UNAVAILABLE = 20,
};

enum remicrfp_fp_context_action {
  REMICRFP_FP_CONTEXT_ASYNC = 0,
  REMICRFP_FP_CONTEXT_GET_RESULT = 1,
};

struct remicrfp_cros_ec_command_v2
{
  guint32 version;
  guint32 command;
  guint32 outsize;
  guint32 insize;
  guint32 result;
  guint8  data[0];
} __attribute__((packed));

struct remicrfp_ec_host_response
{
  guint8  struct_version;
  guint8  checksum;
  guint16 result;
  guint16 data_len;
  guint16 reserved;
} __attribute__((packed));

struct remicrfp_ec_response_get_protocol_info
{
  guint32 protocol_versions;
  guint16 max_request_packet_size;
  guint16 max_response_packet_size;
  guint32 flags;
} __attribute__((packed));

struct remicrfp_ec_params_fp_mode
{
  guint32 mode;
} __attribute__((packed));

struct remicrfp_ec_response_fp_mode
{
  guint32 mode;
} __attribute__((packed));

struct remicrfp_ec_response_fp_info
{
  guint32 vendor_id;
  guint32 product_id;
  guint32 model_id;
  guint32 version;
  guint32 frame_size;
  guint32 pixel_format;
  guint16 width;
  guint16 height;
  guint16 bpp;
  guint16 errors;
  guint32 template_size;
  guint16 template_max;
  guint16 template_valid;
  guint32 template_dirty;
  guint32 template_version;
} __attribute__((packed));

struct remicrfp_fp_sensor_info
{
  guint32 vendor_id;
  guint32 product_id;
  guint32 model_id;
  guint32 version;
  guint16 num_capture_types;
  guint16 errors;
} __attribute__((packed));

struct remicrfp_fp_template_info
{
  guint32 template_size;
  guint16 template_max;
  guint16 template_valid;
  guint32 template_dirty;
  guint32 template_version;
} __attribute__((packed));

struct remicrfp_fp_image_frame_params
{
  guint32 frame_size;
  guint32 pixel_format;
  guint16 width;
  guint16 height;
  guint16 bpp;
  guint8  fp_capture_type;
  guint8  reserved;
} __attribute__((packed));

struct remicrfp_ec_response_fp_info_v2
{
  struct remicrfp_fp_sensor_info        sensor_info;
  struct remicrfp_fp_template_info      template_info;
  struct remicrfp_fp_image_frame_params image_frame_params[REMICRFP_FP_MAX_CAPTURE_TYPES];
} __attribute__((packed));

struct remicrfp_fp_image_frame_params_v2
{
  guint32 frame_size;
  guint32 image_data_offset_bytes;
  guint32 pixel_format;
  guint16 width;
  guint16 height;
  guint16 bpp;
  guint8  fp_capture_type;
  guint8  reserved;
} __attribute__((packed));

struct remicrfp_ec_response_fp_info_v3
{
  struct remicrfp_fp_sensor_info           sensor_info;
  struct remicrfp_fp_template_info         template_info;
  struct remicrfp_fp_image_frame_params_v2 image_frame_params[REMICRFP_FP_MAX_CAPTURE_TYPES];
} __attribute__((packed));

struct remicrfp_ec_params_fp_frame
{
  guint32 offset;
  guint32 size;
} __attribute__((packed));

struct remicrfp_ec_params_fp_template
{
  guint32 offset;
  guint32 size;
  guint8  data[];
} __attribute__((packed));

struct remicrfp_ec_params_fp_context_v1
{
  guint8  action;
  guint8  reserved[3];
  guint32 userid[REMICRFP_FP_CONTEXT_USERID_WORDS];
} __attribute__((packed));

struct remicrfp_ec_response_fp_stats
{
  guint32 capture_time_us;
  guint32 matching_time_us;
  guint32 overall_time_us;
  struct
  {
    guint32 lo;
    guint32 hi;
  } overall_t0;
  guint8 timestamps_invalid;
  gint8  template_matched;
} __attribute__((packed));

struct remicrfp_ec_params_fp_seed
{
  guint16 struct_version;
  guint16 reserved;
  guint8  seed[REMICRFP_FP_CONTEXT_TPM_BYTES];
} __attribute__((packed));

struct remicrfp_ec_response_fp_encryption_status
{
  guint32 valid_flags;
  guint32 status;
} __attribute__((packed));

struct remicrfp_ec_response_get_next_event_v1
{
  guint8 event_type;
  union __attribute__((packed))
  {
    guint32 fp_events;
    guint8  raw[16];
  } data;
} __attribute__((packed));

int          remicrfp_get_fd (FpiDeviceRemiCrfp *self);
const gchar *remicrfp_strresult (int status);
