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

#define FP_COMPONENT "remicrfp"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <glib-unix.h>
#include <gio/gunixinputstream.h>

#include "remicrfp.h"
#include "remicrfp-ec.h"

G_STATIC_ASSERT (sizeof (struct remicrfp_fp_sensor_info) == 20);
G_STATIC_ASSERT (sizeof (struct remicrfp_fp_template_info) == 16);
G_STATIC_ASSERT (sizeof (struct remicrfp_fp_image_frame_params) == 16);
G_STATIC_ASSERT (sizeof (struct remicrfp_ec_response_fp_info_v2) == 196);
G_STATIC_ASSERT (sizeof (struct remicrfp_fp_image_frame_params_v2) == 20);
G_STATIC_ASSERT (sizeof (struct remicrfp_ec_response_fp_info_v3) == 236);

struct _FpiDeviceRemiCrfp
{
  FpDevice parent;
  FpiSsm  *task_ssm;

  int      fd;

  guint16  max_insize;
  guint16  max_outsize;
  guint16  max_templates;
  guint16  template_size;
  guint8   fp_info_version;

  guint8   seed[REMICRFP_FP_CONTEXT_TPM_BYTES];
  guint8   context_key[REMICRFP_FP_CONTEXT_TPM_BYTES];
  guint8   context[REMICRFP_FP_CONTEXT_USERID_BYTES];
};

G_DEFINE_TYPE (FpiDeviceRemiCrfp, fpi_device_remicrfp, FP_TYPE_DEVICE)

/* State machine enums */
enum {
  OPEN_GET_PROTO_INFO,
  OPEN_GET_FP_INFO,
  OPEN_STATES,
};

enum {
  CLEAR_STORAGE_SET_IDLE,
  CLEAR_STORAGE_RESET_SENSOR,
  CLEAR_STORAGE_WAIT_IDLE,
  CLEAR_STORAGE_DONE,
  CLEAR_STORAGE_STATES,
};

enum {
  FINGER_UP_START,
  FINGER_UP_DONE,
  FINGER_UP_TIMEOUT,
  FINGER_UP_STATES,
};

enum {
  KEYS_ENC_STATUS,
  KEYS_SET_SEED,
  KEYS_CTX_ASYNC,
  KEYS_CTX_POLL,
  KEYS_DONE,
  KEYS_STATES,
};

enum {
  DOWNLOAD_CHUNK,
  DOWNLOAD_FINISHED,
  DOWNLOAD_STATES,
};

enum {
  UPLOAD_NEXT_PRINT,
  UPLOAD_CHUNK,
  UPLOAD_DONE,
  UPLOAD_STATES,
};

enum {
  ENROLL_CHECK_CAPACITY,
  ENROLL_ENSURE_KEYS,
  ENROLL_SENSOR_SUBMIT,
  ENROLL_WAIT_EVENT,
  ENROLL_CHECK_MODE,
  ENROLL_WAIT_FINGER_UP,
  ENROLL_COMMIT,
  ENROLL_RESET,
  ENROLL_STATES,
};

enum {
  VERIFY_CLEAR_STORAGE,
  VERIFY_FINGER_UP,
  VERIFY_ENSURE_KEYS,
  VERIFY_UPLOAD_TEMPLATES,
  VERIFY_MATCH_SUBMIT,
  VERIFY_WAIT_EVENT,
  VERIFY_CHECK_MODE,
  VERIFY_CHECK_INFO,
  VERIFY_RESET,
  VERIFY_STATES,
};

/* Per-SSM context */
typedef struct
{
  FpiSsm        *ssm;
  GSource       *timeout;
  GInputStream  *poll_stream;
  guint          poll_source;
  int            timeout_state;
  guint32        last_fp_events;

  gpointer       sub_data;
  GDestroyNotify sub_data_destroy;
} SsmData;

typedef struct
{
  int stage;
} EnrollData;

typedef struct
{
  int      poll_attempts;
  gboolean mode_cleared;
} KeysData;

typedef struct
{
  guint32 offset;
  guint32 buf_offset;
  gsize   remaining;
  guint8 *buffer;
  int     retries;
} DownloadData;

typedef struct
{
  GPtrArray *prints;
  guint      current_print;
  guint8    *data;
  guint32    offset;
  gsize      remaining;
} UploadData;

static const FpIdEntry remicrfp_id_table[] = {
  { .udev_types = FPI_DEVICE_UDEV_SUBTYPE_MISC, .misc_name = "cros_fp" },
  { .udev_types = 0 }
};

static const gchar *const remicrfp_ec_status_names[] = {
  "SUCCESS",
  "INVALID_COMMAND",
  "ERROR",
  "INVALID_PARAM",
  "ACCESS_DENIED",
  "INVALID_RESPONSE",
  "INVALID_VERSION",
  "INVALID_CHECKSUM",
  "IN_PROGRESS",
  "UNAVAILABLE",
  "TIMEOUT",
  "OVERFLOW",
  "INVALID_HEADER",
  "REQUEST_TRUNCATED",
  "RESPONSE_TOO_BIG",
  "BUS_ERROR",
  "BUSY",
  "INVALID_HEADER_VERSION",
  "INVALID_HEADER_CRC",
  "INVALID_DATA_CRC",
  "DUP_UNAVAILABLE",
};

int
remicrfp_get_fd (FpiDeviceRemiCrfp *self)
{
  g_return_val_if_fail (FPI_IS_DEVICE_REMICRFP (self), -1);
  return self->fd;
}

const gchar *
remicrfp_strresult (int status)
{
  if (status < 0 || status >= (int) G_N_ELEMENTS (remicrfp_ec_status_names))
    return "<unknown>";
  return remicrfp_ec_status_names[status];
}

/* SSM lifecycle helpers */
static void
ssm_data_free (gpointer ptr)
{
  SsmData *data = ptr;

  g_clear_handle_id (&data->poll_source, g_source_remove);
  g_clear_object (&data->poll_stream);
  g_clear_pointer (&data->timeout, g_source_destroy);

  if (data->sub_data_destroy)
    data->sub_data_destroy (data->sub_data);

  g_free (data);
}

static SsmData *
ssm_attach_data (FpiSsm        *ssm,
                 gpointer       sub_data,
                 GDestroyNotify sub_data_destroy)
{
  SsmData *data = g_new0 (SsmData, 1);

  data->ssm = ssm;
  data->sub_data = sub_data;
  data->sub_data_destroy = sub_data_destroy;
  fpi_ssm_set_data (ssm, data, ssm_data_free);
  return data;
}

static void
remicrfp_start_subsm (FpiDeviceRemiCrfp *self,
                      FpiSsm            *sub,
                      gpointer           sub_data,
                      GDestroyNotify     sub_data_destroy)
{
  g_assert (self->task_ssm != NULL);
  ssm_attach_data (sub, sub_data, sub_data_destroy);
  fpi_ssm_start_subsm (self->task_ssm, sub);
}

static void
download_data_free (gpointer ptr)
{
  DownloadData *ddata = ptr;

  g_clear_pointer (&ddata->buffer, g_free);
  g_free (ddata);
}

static void
upload_data_free (gpointer ptr)
{
  UploadData *udata = ptr;

  g_clear_pointer (&udata->data, g_free);
  g_clear_pointer (&udata->prints, g_ptr_array_unref);
  g_free (udata);
}

/* FpPrint raw template helpers */
static void
remicrfp_set_print_data (FpPrint      *print,
                         const guint8 *tmpl,
                         gsize         tmpl_size)
{
  GVariant *fpi_data;

  if (!tmpl || tmpl_size == 0)
    {
      tmpl = NULL;
      tmpl_size = 0;
    }

  fpi_data = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                        tmpl, tmpl_size, sizeof (guint8));
  g_object_set (print, "fpi-data", fpi_data, NULL);
}

static gboolean
remicrfp_get_print_data (FpPrint  *print,
                         guint8  **tmpl,
                         gsize    *tmpl_size,
                         GError  **error)
{
  g_autoptr(GVariant) fpi_data = NULL;
  const guint8 *raw = NULL;
  gsize raw_size = 0;

  if (tmpl)
    *tmpl = NULL;
  if (tmpl_size)
    *tmpl_size = 0;

  g_object_get (print, "fpi-data", &fpi_data, NULL);
  if (!fpi_data)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                           "Print contains no template data");
      return FALSE;
    }

  raw = g_variant_get_fixed_array (fpi_data, &raw_size, sizeof (guint8));
  if (!raw || raw_size == 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                           "Print template data is empty");
      return FALSE;
    }

  if (tmpl)
    *tmpl = g_memdup2 (raw, raw_size);
  if (tmpl_size)
    *tmpl_size = raw_size;

  return TRUE;
}

/* Key derivation (persistent per-machine + per-user via HMAC-SHA256) */
static void
remicrfp_hmac_sha256 (const guint8 *key,
                      gsize         key_len,
                      const gchar  *data,
                      gsize         data_len,
                      guint8       *out,
                      gsize         out_len)
{
  g_autoptr(GHmac) hmac = g_hmac_new (G_CHECKSUM_SHA256, key, key_len);
  gsize len = out_len;

  g_hmac_update (hmac, (const guchar *) data, data_len);
  g_hmac_get_digest (hmac, out, &len);
  g_assert (len == out_len);
}

static void
remicrfp_init_keys (FpiDeviceRemiCrfp *self)
{
  G_STATIC_ASSERT (sizeof (self->seed) == REMICRFP_FP_CONTEXT_TPM_BYTES);
  G_STATIC_ASSERT (sizeof (self->context_key) == REMICRFP_FP_CONTEXT_TPM_BYTES);
  G_STATIC_ASSERT (sizeof (self->context) == REMICRFP_FP_CONTEXT_USERID_BYTES);
  G_STATIC_ASSERT (sizeof (REMICRFP_EMUL_SEED) - 1 == REMICRFP_FP_CONTEXT_TPM_BYTES);
  G_STATIC_ASSERT (sizeof (REMICRFP_EMUL_CONTEXT) - 1 == REMICRFP_FP_CONTEXT_USERID_BYTES);

  if (fpi_device_emulation_mode_enabled (FP_DEVICE (self)))
    {
      memcpy (self->seed, REMICRFP_EMUL_SEED, sizeof (self->seed));
      memcpy (self->context, REMICRFP_EMUL_CONTEXT, sizeof (self->context));
      return;
    }

  g_autofree gchar *machine_id = NULL;
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  guint8 master[32];
  gsize master_len = sizeof (master);

  if (g_file_get_contents ("/etc/machine-id", &machine_id, NULL, NULL))
    {
      g_strstrip (machine_id);
      if (machine_id[0] != '\0')
        g_checksum_update (checksum, (const guchar *) machine_id, strlen (machine_id));
      else
        g_clear_pointer (&machine_id, g_free);
    }

  if (!machine_id)
    {
      fp_warn ("Unable to read /etc/machine-id; falling back to default key material");
      g_checksum_update (checksum,
                         (const guchar *) REMICRFP_EMUL_SEED,
                         sizeof (REMICRFP_EMUL_SEED) - 1);
    }

  g_checksum_get_digest (checksum, master, &master_len);
  g_assert (master_len == sizeof (master));

  remicrfp_hmac_sha256 (master, sizeof (master),
                        "crosfp/v1/fp-seed", strlen ("crosfp/v1/fp-seed"),
                        self->seed, sizeof (self->seed));
  remicrfp_hmac_sha256 (master, sizeof (master),
                        "crosfp/v1/context-key", strlen ("crosfp/v1/context-key"),
                        self->context_key, sizeof (self->context_key));
  remicrfp_hmac_sha256 (self->context_key, sizeof (self->context_key),
                        "crosfp/v1/user:", strlen ("crosfp/v1/user:"),
                        self->context, sizeof (self->context));
}

static gboolean
remicrfp_derive_user_context (FpiDeviceRemiCrfp *self,
                              FpDevice          *device,
                              GError           **error)
{
  const gchar *username = NULL;
  g_autofree gchar *label = NULL;
  FpiDeviceAction action;

  if (fpi_device_emulation_mode_enabled (device))
    return TRUE;

  action = fpi_device_get_current_action (device);
  if (action == FPI_DEVICE_ACTION_ENROLL)
    {
      FpPrint *print = NULL;

      fpi_device_get_enroll_data (device, &print);
      if (print)
        username = fp_print_get_username (print);
    }
  else if (action == FPI_DEVICE_ACTION_VERIFY)
    {
      FpPrint *print = NULL;

      fpi_device_get_verify_data (device, &print);
      if (print)
        username = fp_print_get_username (print);
    }
  else if (action == FPI_DEVICE_ACTION_IDENTIFY)
    {
      GPtrArray *prints = NULL;

      fpi_device_get_identify_data (device, &prints);
      if (prints)
        {
          for (guint i = 0; i < prints->len; i++)
            {
              FpPrint *print = g_ptr_array_index (prints, i);
              const gchar *u = fp_print_get_username (print);

              if (i == 0)
                {
                  username = u;
                }
              else if (g_strcmp0 (username, u) != 0)
                {
                  g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_NOT_SUPPORTED,
                                       "FPMCU supports only a single user context per identify gallery");
                  return FALSE;
                }
            }
        }
    }

  label = g_strdup_printf ("crosfp/v1/user:%s", username ? username : "");
  remicrfp_hmac_sha256 (self->context_key, sizeof (self->context_key),
                        label, strlen (label),
                        self->context, sizeof (self->context));
  return TRUE;
}

/* EC_CMD_FP_INFO v1/v2/v3 helpers */
static gsize
remicrfp_fp_info_response_size (guint8 version)
{
  switch (version)
    {
    case 3:
      return sizeof (struct remicrfp_ec_response_fp_info_v3);

    case 2:
      return sizeof (struct remicrfp_ec_response_fp_info_v2);

    default:
      return sizeof (struct remicrfp_ec_response_fp_info);
    }
}

static RemiCrfpEcTransfer *
remicrfp_fp_info_transfer_new (FpDevice *device, guint8 version)
{
  return remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_INFO, version,
                                       NULL, 0,
                                       remicrfp_fp_info_response_size (version));
}

static gboolean
remicrfp_fp_info_unpack (guint8                               version,
                         const void                          *indata,
                         int                                  inlen,
                         struct remicrfp_ec_response_fp_info *out,
                         GError                             **error)
{
  memset (out, 0, sizeof (*out));

  if (version == 1)
    {
      if (inlen < (int) sizeof (*out))
        {
          g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                       "Short EC_CMD_FP_INFO v1 response (%d bytes, need %zu)",
                       inlen, sizeof (*out));
          return FALSE;
        }
      memcpy (out, indata, sizeof (*out));
      return TRUE;
    }

  if (version == 2)
    {
      const gsize hdr_len = offsetof (struct remicrfp_ec_response_fp_info_v2,
                                      image_frame_params);
      const struct remicrfp_ec_response_fp_info_v2 *v2 = indata;

      if (inlen < (int) hdr_len)
        {
          g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                       "Short EC_CMD_FP_INFO v2 response (%d bytes, need %zu)",
                       inlen, hdr_len);
          return FALSE;
        }

      out->vendor_id = v2->sensor_info.vendor_id;
      out->product_id = v2->sensor_info.product_id;
      out->model_id = v2->sensor_info.model_id;
      out->version = v2->sensor_info.version;
      out->errors = v2->sensor_info.errors;

      if (v2->sensor_info.num_capture_types > 0 &&
          inlen >= (int) (hdr_len + sizeof (struct remicrfp_fp_image_frame_params)))
        {
          out->frame_size = v2->image_frame_params[0].frame_size;
          out->pixel_format = v2->image_frame_params[0].pixel_format;
          out->width = v2->image_frame_params[0].width;
          out->height = v2->image_frame_params[0].height;
          out->bpp = v2->image_frame_params[0].bpp;
        }

      out->template_size = v2->template_info.template_size;
      out->template_max = v2->template_info.template_max;
      out->template_valid = v2->template_info.template_valid;
      out->template_dirty = v2->template_info.template_dirty;
      out->template_version = v2->template_info.template_version;
      return TRUE;
    }

  /* version == 3 */
  {
    const gsize hdr_len = offsetof (struct remicrfp_ec_response_fp_info_v3,
                                    image_frame_params);
    const struct remicrfp_ec_response_fp_info_v3 *v3 = indata;

    if (inlen < (int) hdr_len)
      {
        g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                     "Short EC_CMD_FP_INFO v3 response (%d bytes, need %zu)",
                     inlen, hdr_len);
        return FALSE;
      }

    out->vendor_id = v3->sensor_info.vendor_id;
    out->product_id = v3->sensor_info.product_id;
    out->model_id = v3->sensor_info.model_id;
    out->version = v3->sensor_info.version;
    out->errors = v3->sensor_info.errors;

    if (v3->sensor_info.num_capture_types > 0 &&
        inlen >= (int) (hdr_len + sizeof (struct remicrfp_fp_image_frame_params_v2)))
      {
        out->frame_size = v3->image_frame_params[0].frame_size;
        out->pixel_format = v3->image_frame_params[0].pixel_format;
        out->width = v3->image_frame_params[0].width;
        out->height = v3->image_frame_params[0].height;
        out->bpp = v3->image_frame_params[0].bpp;
      }

    out->template_size = v3->template_info.template_size;
    out->template_max = v3->template_info.template_max;
    out->template_valid = v3->template_info.template_valid;
    out->template_dirty = v3->template_info.template_dirty;
    out->template_version = v3->template_info.template_version;
    return TRUE;
  }
}

static gboolean
remicrfp_parse_proto_info (const struct remicrfp_ec_response_get_protocol_info *info,
                           guint16                                             *max_insize,
                           guint16                                             *max_outsize,
                           GError                                             **error)
{
  const gsize header = sizeof (struct remicrfp_ec_host_response);
  const gsize min_out = offsetof (struct remicrfp_ec_params_fp_template, data) + 4 + 1;
  gsize derived_in;
  gsize derived_out;

  fp_dbg ("EC protocol info: versions=0x%x max_req=%u max_resp=%u flags=0x%x",
          info->protocol_versions,
          info->max_request_packet_size,
          info->max_response_packet_size,
          info->flags);

  if (info->max_response_packet_size < header ||
      info->max_request_packet_size < header)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "Packet sizes smaller than protocol header (in=%u out=%u)",
                   info->max_response_packet_size,
                   info->max_request_packet_size);
      return FALSE;
    }

  derived_in = MIN ((gsize) REMICRFP_EC_MAX_PARAM_SIZE,
                    info->max_response_packet_size - header);
  derived_out = MIN ((gsize) REMICRFP_EC_MAX_PARAM_SIZE,
                     info->max_request_packet_size - header);

  if (derived_in == 0 || derived_out < min_out)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "Usable EC payload too small (in=%zu out=%zu)",
                   derived_in, derived_out);
      return FALSE;
    }

  *max_insize = derived_in;
  *max_outsize = derived_out;
  return TRUE;
}

static gboolean
remicrfp_parse_fp_info (const struct remicrfp_ec_response_fp_info *info,
                        guint16                                   *max_templates,
                        guint16                                   *template_size,
                        GError                                   **error)
{
  gchar vendor[5] = {
    info->vendor_id & 0xff,
    (info->vendor_id >> 8) & 0xff,
    (info->vendor_id >> 16) & 0xff,
    (info->vendor_id >> 24) & 0xff,
    '\0',
  };

  fp_dbg ("Sensor: vendor='%s' product=0x%x model=0x%x ver=0x%x (%ux%u %ubpp)",
          vendor, info->product_id, info->model_id, info->version,
          info->width, info->height, info->bpp);
  fp_dbg ("Templates: fmt=v%u size=%u valid=%u/%u dirty=0x%x",
          info->template_version, info->template_size,
          info->template_valid, info->template_max, info->template_dirty);

  if (info->template_size == 0 || info->template_size > G_MAXUINT16)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "Invalid template size reported by FPMCU (%u)",
                   info->template_size);
      return FALSE;
    }

  *max_templates = info->template_max;
  *template_size = info->template_size;
  return TRUE;
}

/* Synchronous sensor reset for cancel/suspend/close teardown */
static void
remicrfp_reset_sync (FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  struct remicrfp_ec_params_fp_mode p = { .mode = 0 };
  g_autoptr(RemiCrfpEcTransfer) transfer = NULL;
  g_autoptr(GError) error = NULL;

  if (self->fd < 0)
    return;

  transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                           &p, sizeof (p),
                                           sizeof (struct remicrfp_ec_response_fp_mode));
  if (!remicrfp_ec_transfer_submit_sync (transfer, &error))
    fp_dbg ("remicrfp_reset_sync: failed: %s", error->message);
}

/* MKBP event polling */
static gboolean
remicrfp_read_mkbp_event (GObject *stream, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  SsmData *data = fpi_ssm_get_data (ssm);
  struct remicrfp_ec_response_get_next_event_v1 ev = { 0 };
  gssize rv;
  guint8 event_type;

  g_clear_pointer (&data->timeout, g_source_destroy);

  rv = g_pollable_input_stream_read_nonblocking (G_POLLABLE_INPUT_STREAM (stream),
                                                 &ev, sizeof (ev),
                                                 fpi_device_get_cancellable (device),
                                                 &error);

  if (rv < 0 && g_error_matches (error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK))
    return G_SOURCE_CONTINUE;

  data->poll_source = 0;
  g_clear_object (&data->poll_stream);

  if (rv == 0)
    {
      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                     "Timeout waiting for MKBP event"));
      return G_SOURCE_REMOVE;
    }

  if (rv < 0)
    {
      if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
        {
          fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
          return G_SOURCE_REMOVE;
        }

      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                     "Error reading MKBP event: %s",
                                                     error ? error->message : "unknown"));
      return G_SOURCE_REMOVE;
    }

  event_type = ev.event_type & REMICRFP_EC_MKBP_EVENT_TYPE_MASK;
  if (event_type == REMICRFP_EC_MKBP_EVENT_FINGERPRINT)
    {
      data->last_fp_events = ev.data.fp_events;
      fp_dbg ("MKBP FP event 0x%08x (more=%u)",
              ev.data.fp_events,
              !!(ev.event_type & REMICRFP_EC_MKBP_HAS_MORE_EVENTS));
    }

  fpi_ssm_next_state_delayed (ssm, 1);
  return G_SOURCE_REMOVE;
}

static void
remicrfp_eventmask_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  SsmData *data = fpi_ssm_get_data (ssm);
  g_autoptr(GSource) poll_source = NULL;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fp_dbg ("eventmask ioctl failed (%s), advancing state", error->message);
      fpi_ssm_next_state (ssm);
      return;
    }

  g_clear_handle_id (&data->poll_source, g_source_remove);
  g_clear_object (&data->poll_stream);

  data->poll_stream = g_unix_input_stream_new (self->fd, FALSE);
  poll_source = g_pollable_input_stream_create_source (
    G_POLLABLE_INPUT_STREAM (data->poll_stream),
    fpi_device_get_cancellable (device));
  g_source_set_callback (poll_source, G_SOURCE_FUNC (remicrfp_read_mkbp_event), ssm, NULL);
  data->poll_source = g_source_attach (poll_source, NULL);
}

static void
remicrfp_wait_fp_event (FpiSsm *ssm)
{
  FpDevice *device = fpi_ssm_get_device (ssm);
  RemiCrfpEcTransfer *transfer;

  transfer = remicrfp_ec_transfer_new_eventmask (device,
                                                 1UL << REMICRFP_EC_MKBP_EVENT_FINGERPRINT);
  remicrfp_ec_transfer_submit_eventmask (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_eventmask_cb, ssm);
}

/* Open state machine */
static void
remicrfp_open_proto_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);

  if (!remicrfp_ec_transfer_submit_finish (res, &error) ||
      !remicrfp_parse_proto_info (transfer->indata,
                                  &self->max_insize, &self->max_outsize,
                                  &error))
    {
      g_prefix_error_literal (&error, "Failed to get protocol info: ");
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  fpi_ssm_next_state (ssm);
}

static void
remicrfp_open_fp_info_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  struct remicrfp_ec_response_fp_info info;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      if (transfer->ec_result == EC_RES_INVALID_VERSION)
        {
          guint8 next_version = 0;

          if (self->fp_info_version == 1)
            next_version = 3;
          else if (self->fp_info_version == 3)
            next_version = 2;

          if (next_version != 0)
            {
              RemiCrfpEcTransfer *retry;

              fp_dbg ("EC_CMD_FP_INFO v%u returned INVALID_VERSION, retrying v%u",
                      self->fp_info_version, next_version);
              self->fp_info_version = next_version;
              retry = remicrfp_fp_info_transfer_new (device, self->fp_info_version);
              remicrfp_ec_transfer_submit_cmd (retry,
                                               fpi_device_get_cancellable (device),
                                               remicrfp_open_fp_info_cb, ssm);
              return;
            }
        }

      g_prefix_error_literal (&error, "Failed to query FP info: ");
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  if (!remicrfp_fp_info_unpack (self->fp_info_version, transfer->indata,
                                transfer->inlen, &info, &error) ||
      !remicrfp_parse_fp_info (&info, &self->max_templates,
                               &self->template_size, &error))
    {
      g_prefix_error_literal (&error, "Failed to query FP info: ");
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  fpi_ssm_next_state (ssm);
}

static void
remicrfp_open_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  RemiCrfpEcTransfer *transfer;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case OPEN_GET_PROTO_INFO:
      transfer = remicrfp_ec_transfer_new_cmd (device,
                                               REMICRFP_EC_CMD_GET_PROTOCOL_INFO, 0,
                                               NULL, 0,
                                               sizeof (struct remicrfp_ec_response_get_protocol_info));
      remicrfp_ec_transfer_submit_cmd (transfer,
                                       fpi_device_get_cancellable (device),
                                       remicrfp_open_proto_cb, ssm);
      break;

    case OPEN_GET_FP_INFO:
      transfer = remicrfp_fp_info_transfer_new (device, self->fp_info_version);
      remicrfp_ec_transfer_submit_cmd (transfer,
                                       fpi_device_get_cancellable (device),
                                       remicrfp_open_fp_info_cb, ssm);
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
remicrfp_open_ssm_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);

  self->task_ssm = NULL;
  if (error && self->fd >= 0)
    {
      close (self->fd);
      self->fd = -1;
    }

  fpi_device_open_complete (device, error);
}

/* Clear storage sub-SSM */
static void
remicrfp_wait_idle_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  guint32 mode;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  mode = ((struct remicrfp_ec_response_fp_mode *) transfer->indata)->mode;
  if (mode == 0)
    fpi_ssm_next_state (ssm);
  else
    fpi_ssm_jump_to_state_delayed (ssm, fpi_ssm_get_cur_state (ssm), 100);
}

static void
remicrfp_clear_storage_run_state (FpiSsm *ssm, FpDevice *device)
{
  RemiCrfpEcTransfer *transfer;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case CLEAR_STORAGE_SET_IDLE:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = 0 };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }

    case CLEAR_STORAGE_RESET_SENSOR:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = REMICRFP_FP_MODE_RESET_SENSOR };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }

    case CLEAR_STORAGE_WAIT_IDLE:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = REMICRFP_FP_MODE_DONT_CHANGE };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_wait_idle_cb, ssm);
        break;
      }

    case CLEAR_STORAGE_DONE:
      if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_CLEAR_STORAGE)
        fpi_device_clear_storage_complete (device, NULL);
      fpi_ssm_mark_completed (ssm);
      break;
    }
}

/* Finger-up sub-SSM */
static void
remicrfp_finger_up_timeout_cb (FpDevice *device, gpointer user_data)
{
  SsmData *data = user_data;

  data->timeout = NULL;
  g_clear_handle_id (&data->poll_source, g_source_remove);
  g_clear_object (&data->poll_stream);

  fpi_ssm_jump_to_state_delayed (data->ssm, data->timeout_state, 1);
}

static void
remicrfp_finger_up_mode_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  remicrfp_wait_fp_event (ssm);
}

static void
remicrfp_finger_up_run_state (FpiSsm *ssm, FpDevice *device)
{
  switch (fpi_ssm_get_cur_state (ssm))
    {
    case FINGER_UP_START:
      {
        SsmData *data = fpi_ssm_get_data (ssm);
        guint32 mode = REMICRFP_FP_MODE_FINGER_UP;
        struct remicrfp_ec_params_fp_mode p;
        RemiCrfpEcTransfer *transfer;

        if (data->sub_data)
          mode |= *(guint32 *) data->sub_data;

        p.mode = mode;
        data->timeout_state = FINGER_UP_TIMEOUT;
        data->timeout = fpi_device_add_timeout (device, 5000,
                                                remicrfp_finger_up_timeout_cb,
                                                data, NULL);

        fpi_device_report_finger_status_changes (device,
                                                 FP_FINGER_STATUS_NONE,
                                                 FP_FINGER_STATUS_NEEDED);

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_finger_up_mode_cb, ssm);
        break;
      }

    case FINGER_UP_DONE:
      fpi_ssm_mark_completed (ssm);
      break;

    case FINGER_UP_TIMEOUT:
      fpi_ssm_mark_failed (ssm,
                           fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
      break;
    }
}

/* Keys sub-SSM */
static void
remicrfp_keys_enc_status_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  struct remicrfp_ec_response_fp_encryption_status *resp;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  resp = transfer->indata;
  fp_dbg ("FPMCU encryption status: 0x%x (valid=0x%x)",
          resp->status, resp->valid_flags);

  if (!(resp->status & REMICRFP_FP_ENC_STATUS_SEED_SET))
    fpi_ssm_next_state (ssm); /* KEYS_SET_SEED */
  else
    fpi_ssm_jump_to_state (ssm, KEYS_CTX_ASYNC);
}

static void
remicrfp_keys_clear_mode_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  fpi_ssm_jump_to_state (ssm, KEYS_CTX_ASYNC);
}

static void
remicrfp_keys_ctx_async_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  SsmData *data = fpi_ssm_get_data (ssm);
  KeysData *kdata = data->sub_data;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      if (transfer->ec_result == EC_RES_INVALID_PARAM && !kdata->mode_cleared)
        {
          struct remicrfp_ec_params_fp_mode p = { .mode = 0 };
          RemiCrfpEcTransfer *reset;

          fp_dbg ("FP_CONTEXT returned INVALID_PARAM, clearing leftover FP mode");
          kdata->mode_cleared = TRUE;
          reset = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                &p, sizeof (p),
                                                sizeof (struct remicrfp_ec_response_fp_mode));
          remicrfp_ec_transfer_submit_cmd (reset,
                                           fpi_device_get_cancellable (device),
                                           remicrfp_keys_clear_mode_cb, ssm);
          return;
        }

      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  fpi_ssm_next_state (ssm); /* KEYS_CTX_POLL */
}

static void
remicrfp_keys_ctx_poll_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  SsmData *data = fpi_ssm_get_data (ssm);
  KeysData *kdata = data->sub_data;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      if (g_error_matches (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_BUSY) &&
          kdata->poll_attempts < 40)
        {
          kdata->poll_attempts++;
          g_clear_error (&error);
          fpi_ssm_jump_to_state_delayed (ssm, KEYS_CTX_POLL, 80);
          return;
        }

      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  fpi_ssm_next_state (ssm); /* KEYS_DONE */
}

static void
remicrfp_keys_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  RemiCrfpEcTransfer *transfer;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case KEYS_ENC_STATUS:
      {
        g_autoptr(GError) error = NULL;

        if (!remicrfp_derive_user_context (self, device, &error))
          {
            fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
            break;
          }

        transfer = remicrfp_ec_transfer_new_cmd (device,
                                                 REMICRFP_EC_CMD_FP_ENC_STATUS, 0,
                                                 NULL, 0,
                                                 sizeof (struct remicrfp_ec_response_fp_encryption_status));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_keys_enc_status_cb, ssm);
        break;
      }

    case KEYS_SET_SEED:
      {
        struct remicrfp_ec_params_fp_seed p = {
          .struct_version = REMICRFP_FP_TEMPLATE_FORMAT_VERSION,
        };

        memcpy (p.seed, self->seed, sizeof (p.seed));
        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_SEED, 0,
                                                 &p, sizeof (p), 0);
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }

    case KEYS_CTX_ASYNC:
      {
        struct remicrfp_ec_params_fp_context_v1 p = {
          .action = REMICRFP_FP_CONTEXT_ASYNC,
        };

        memcpy (p.userid, self->context, sizeof (p.userid));
        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_CONTEXT, 1,
                                                 &p, sizeof (p), 0);
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_keys_ctx_async_cb, ssm);
        break;
      }

    case KEYS_CTX_POLL:
      {
        struct remicrfp_ec_params_fp_context_v1 p = {
          .action = REMICRFP_FP_CONTEXT_GET_RESULT,
        };

        memcpy (p.userid, self->context, sizeof (p.userid));
        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_CONTEXT, 1,
                                                 &p, sizeof (p), 0);
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_keys_ctx_poll_cb, ssm);
        break;
      }

    case KEYS_DONE:
      fpi_ssm_mark_completed (ssm);
      break;
    }
}

/* Template download sub-SSM */
static void
remicrfp_download_chunk_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  SsmData *data = fpi_ssm_get_data (ssm);
  DownloadData *ddata = data->sub_data;
  gsize stride = MIN (self->max_insize, ddata->remaining);

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      if (g_error_matches (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_BUSY) &&
          ddata->retries < 3)
        {
          struct remicrfp_ec_params_fp_frame p = {
            .offset = ddata->offset,
            .size = stride,
          };
          RemiCrfpEcTransfer *retry;

          ddata->retries++;
          retry = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_FRAME, 0,
                                                &p, sizeof (p), stride);
          remicrfp_ec_transfer_submit_cmd (retry,
                                           fpi_device_get_cancellable (device),
                                           remicrfp_download_chunk_cb, ssm);
          return;
        }

      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  memcpy (ddata->buffer + ddata->buf_offset, transfer->indata, stride);
  ddata->offset += stride;
  ddata->buf_offset += stride;
  ddata->remaining -= stride;

  if (ddata->remaining > 0)
    fpi_ssm_jump_to_state (ssm, DOWNLOAD_CHUNK);
  else
    fpi_ssm_next_state (ssm);
}

static void
remicrfp_download_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  SsmData *data = fpi_ssm_get_data (ssm);
  DownloadData *ddata = data->sub_data;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case DOWNLOAD_CHUNK:
      {
        gsize stride = MIN (self->max_insize, ddata->remaining);
        struct remicrfp_ec_params_fp_frame p = {
          .offset = ddata->offset,
          .size = stride,
        };
        RemiCrfpEcTransfer *transfer;

        ddata->retries = 0;
        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_FRAME, 0,
                                                 &p, sizeof (p), stride);
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_download_chunk_cb, ssm);
        break;
      }

    case DOWNLOAD_FINISHED:
      {
        FpPrint *print = NULL;
        g_autofree gchar *user_id = NULL;

        fpi_device_get_enroll_data (device, &print);
        user_id = fpi_print_generate_user_id (print);
        g_object_set (print, "description", user_id, NULL);

        fpi_print_set_type (print, FPI_PRINT_RAW);
        remicrfp_set_print_data (print, ddata->buffer, ddata->buf_offset);
        fpi_ssm_mark_completed (ssm);
        break;
      }
    }
}

/* Template upload sub-SSM */
static void
remicrfp_upload_chunk_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  SsmData *data = fpi_ssm_get_data (ssm);
  UploadData *udata = data->sub_data;
  gsize max_chunk;
  guint32 tlen;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  max_chunk = self->max_outsize -
              offsetof (struct remicrfp_ec_params_fp_template, data) - 4;
  tlen = MIN (max_chunk, udata->remaining);
  udata->offset += tlen;
  udata->remaining -= tlen;

  if (udata->remaining > 0)
    {
      fpi_ssm_jump_to_state (ssm, UPLOAD_CHUNK);
    }
  else
    {
      udata->current_print++;
      udata->offset = 0;
      fpi_ssm_jump_to_state (ssm, UPLOAD_NEXT_PRINT);
    }
}

static void
remicrfp_upload_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  SsmData *data = fpi_ssm_get_data (ssm);
  UploadData *udata = data->sub_data;
  gsize max_chunk = self->max_outsize -
                    offsetof (struct remicrfp_ec_params_fp_template, data) - 4;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case UPLOAD_NEXT_PRINT:
      {
        g_autoptr(GError) error = NULL;
        FpPrint *print;
        g_autofree guint8 *tmpl = NULL;
        gsize size = 0;

        if (!udata->prints || udata->current_print >= udata->prints->len)
          {
            fpi_ssm_jump_to_state (ssm, UPLOAD_DONE);
            break;
          }

        if (udata->current_print >= self->max_templates)
          {
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_FULL,
                                                           "Gallery exceeds max device templates (%u)",
                                                           self->max_templates));
            break;
          }

        print = g_ptr_array_index (udata->prints, udata->current_print);
        if (!remicrfp_get_print_data (print, &tmpl, &size, &error))
          {
            fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
            break;
          }

        g_clear_pointer (&udata->data, g_free);
        udata->data = g_steal_pointer (&tmpl);
        udata->remaining = size;
        udata->offset = 0;
        fpi_ssm_jump_to_state (ssm, UPLOAD_CHUNK);
        break;
      }

    case UPLOAD_CHUNK:
      {
        guint32 tlen = MIN (max_chunk, udata->remaining);
        gsize struct_size = offsetof (struct remicrfp_ec_params_fp_template, data) + tlen;
        g_autofree struct remicrfp_ec_params_fp_template *p = g_malloc0 (struct_size);
        RemiCrfpEcTransfer *transfer;

        p->offset = udata->offset;
        p->size = tlen;
        if (udata->remaining <= max_chunk)
          p->size |= REMICRFP_FP_TEMPLATE_COMMIT;

        memcpy (p->data, udata->data + udata->offset, tlen);

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_TEMPLATE, 0,
                                                 p, struct_size, 0);
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_upload_chunk_cb, ssm);
        break;
      }

    case UPLOAD_DONE:
      fpi_ssm_mark_completed (ssm);
      break;
    }
}

/* Enroll state machine */
static void
remicrfp_enroll_capacity_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  struct remicrfp_ec_response_fp_info info;

  if (!remicrfp_ec_transfer_submit_finish (res, &error) ||
      !remicrfp_fp_info_unpack (self->fp_info_version, transfer->indata,
                                transfer->inlen, &info, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  if (info.template_max != 0 && info.template_valid >= info.template_max)
    {
      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_DATA_FULL,
                                                     "On-device storage is full (%u/%u)",
                                                     info.template_valid,
                                                     info.template_max));
      return;
    }

  fpi_ssm_next_state (ssm);
}

static void
remicrfp_enroll_check_mode_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  SsmData *data = fpi_ssm_get_data (ssm);
  EnrollData *edata = data->sub_data;
  const int nr_stages = fp_device_get_nr_enroll_stages (device);
  guint32 mode;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  mode = ((struct remicrfp_ec_response_fp_mode *) transfer->indata)->mode;

  if (mode & REMICRFP_FP_MODE_ENROLL_SESSION)
    {
      if (mode & REMICRFP_FP_MODE_ENROLL_IMAGE)
        {
          fpi_ssm_jump_to_state (ssm, ENROLL_WAIT_EVENT);
          return;
        }

      /* A capture just completed; inspect MKBP enroll event. */
      guint errcode = REMICRFP_EC_MKBP_FP_ERR_ENROLL_OK;
      guint progress = 0;

      if (data->last_fp_events & REMICRFP_EC_MKBP_FP_ENROLL)
        {
          errcode = REMICRFP_EC_MKBP_FP_ERRCODE (data->last_fp_events);
          progress = REMICRFP_EC_MKBP_FP_ENROLL_PROGRESS (data->last_fp_events);
        }

      switch (errcode)
        {
        case REMICRFP_EC_MKBP_FP_ERR_ENROLL_OK:
          {
            int target = edata->stage + 1;

            if (progress > 0)
              target = MAX (target, (int) ((progress * nr_stages) / 100));

            edata->stage = MIN (target, nr_stages);
            fpi_device_enroll_progress (device, edata->stage, NULL, NULL);
            break;
          }

        case REMICRFP_EC_MKBP_FP_ERR_ENROLL_IMMOBILE:
          fpi_device_enroll_progress (device, edata->stage, NULL,
                                      fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
          break;

        case REMICRFP_EC_MKBP_FP_ERR_ENROLL_LOW_COVERAGE:
          fpi_device_enroll_progress (device, edata->stage, NULL,
                                      fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER));
          break;

        default:
          fpi_device_enroll_progress (device, edata->stage, NULL,
                                      fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL));
          break;
        }

      fpi_ssm_jump_to_state (ssm, ENROLL_WAIT_FINGER_UP);
    }
  else if (mode == 0)
    {
      edata->stage = MIN (edata->stage + 1, nr_stages);
      fpi_device_enroll_progress (device, edata->stage, NULL, NULL);
      fpi_device_report_finger_status_changes (device,
                                               FP_FINGER_STATUS_PRESENT,
                                               FP_FINGER_STATUS_NONE);
      fpi_ssm_jump_to_state (ssm, ENROLL_COMMIT);
    }
  else
    {
      fpi_device_report_finger_status_changes (device,
                                               FP_FINGER_STATUS_PRESENT,
                                               FP_FINGER_STATUS_NONE);
      fpi_device_enroll_progress (device, edata->stage, NULL,
                                  fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                            "Unexpected FP mode: 0x%x", mode));
      fpi_ssm_jump_to_state (ssm, ENROLL_SENSOR_SUBMIT);
    }
}

static void
remicrfp_enroll_finger_up_done (FpiSsm *sub, FpDevice *device, GError *error)
{
  g_autoptr(GError) local_error = error;
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  FpiSsm *parent = self->task_ssm;

  if (!parent)
    return;

  if (local_error)
    {
      if (g_error_matches (local_error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_REMOVE_FINGER))
        {
          SsmData *data = fpi_ssm_get_data (parent);
          EnrollData *edata = data->sub_data;

          fpi_device_enroll_progress (device, edata->stage, NULL,
                                      g_steal_pointer (&local_error));
          fpi_ssm_jump_to_state (parent, ENROLL_WAIT_FINGER_UP);
          return;
        }

      fpi_ssm_mark_failed (parent, g_steal_pointer (&local_error));
      return;
    }

  fpi_ssm_jump_to_state (parent, ENROLL_SENSOR_SUBMIT);
}

static void
remicrfp_enroll_commit_info_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  struct remicrfp_ec_response_fp_info info;
  DownloadData *ddata;
  FpiSsm *sub;

  if (!remicrfp_ec_transfer_submit_finish (res, &error) ||
      !remicrfp_fp_info_unpack (self->fp_info_version, transfer->indata,
                                transfer->inlen, &info, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  if (info.template_valid == 0)
    {
      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                     "No enrolled template reported after enroll"));
      return;
    }

  ddata = g_new0 (DownloadData, 1);
  ddata->offset = ((guint32) (info.template_valid - 1) + REMICRFP_FP_FRAME_INDEX_TEMPLATE)
                  << REMICRFP_FP_FRAME_INDEX_SHIFT;
  ddata->remaining = self->template_size;
  ddata->buffer = g_malloc0 (self->template_size);

  sub = fpi_ssm_new (device, remicrfp_download_run_state, DOWNLOAD_STATES);
  remicrfp_start_subsm (self, sub, ddata, download_data_free);
}

static void
remicrfp_enroll_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  RemiCrfpEcTransfer *transfer;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ENROLL_CHECK_CAPACITY:
      transfer = remicrfp_fp_info_transfer_new (device, self->fp_info_version);
      remicrfp_ec_transfer_submit_cmd (transfer,
                                       fpi_device_get_cancellable (device),
                                       remicrfp_enroll_capacity_cb, ssm);
      break;

    case ENROLL_ENSURE_KEYS:
      {
        FpiSsm *sub = fpi_ssm_new (device, remicrfp_keys_run_state, KEYS_STATES);

        remicrfp_start_subsm (self, sub, g_new0 (KeysData, 1), g_free);
        break;
      }

    case ENROLL_SENSOR_SUBMIT:
      {
        struct remicrfp_ec_params_fp_mode p = {
          .mode = REMICRFP_FP_MODE_ENROLL_SESSION | REMICRFP_FP_MODE_ENROLL_IMAGE,
        };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }

    case ENROLL_WAIT_EVENT:
      fpi_device_report_finger_status_changes (device,
                                               FP_FINGER_STATUS_NEEDED,
                                               FP_FINGER_STATUS_NONE);
      remicrfp_wait_fp_event (ssm);
      break;

    case ENROLL_CHECK_MODE:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = REMICRFP_FP_MODE_DONT_CHANGE };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_enroll_check_mode_cb, ssm);
        break;
      }

    case ENROLL_WAIT_FINGER_UP:
      {
        FpiSsm *sub = fpi_ssm_new (device, remicrfp_finger_up_run_state, FINGER_UP_STATES);
        guint32 *extra = g_new (guint32, 1);

        *extra = REMICRFP_FP_MODE_ENROLL_SESSION;
        ssm_attach_data (sub, extra, g_free);
        fpi_ssm_start (sub, remicrfp_enroll_finger_up_done);
        break;
      }

    case ENROLL_COMMIT:
      transfer = remicrfp_fp_info_transfer_new (device, self->fp_info_version);
      remicrfp_ec_transfer_submit_cmd (transfer,
                                       fpi_device_get_cancellable (device),
                                       remicrfp_enroll_commit_info_cb, ssm);
      break;

    case ENROLL_RESET:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = 0 };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer, NULL,
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }
    }
}

static void
remicrfp_enroll_ssm_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  FpPrint *print = NULL;

  self->task_ssm = NULL;

  if (error)
    {
      fpi_device_action_error (device, error);
      return;
    }

  fpi_device_get_enroll_data (device, &print);
  fpi_device_enroll_complete (device, g_object_ref (print), NULL);
}

/* Verify / Identify state machine */
static void
remicrfp_complete_verification (FpiSsm  *ssm,
                                FpPrint *matched_print,
                                FpPrint *scanned_print)
{
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceAction action = fpi_device_get_current_action (device);

  if (action == FPI_DEVICE_ACTION_IDENTIFY)
    fpi_device_identify_report (device, matched_print, scanned_print, NULL);
  else if (action == FPI_DEVICE_ACTION_VERIFY)
    fpi_device_verify_report (device,
                              matched_print ? FPI_MATCH_SUCCESS : FPI_MATCH_FAIL,
                              scanned_print, NULL);

  fpi_ssm_jump_to_state (ssm, VERIFY_RESET);
}

static void
remicrfp_verify_stats_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) prints = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  struct remicrfp_ec_response_fp_stats *stats;
  gint8 idx;
  FpPrint *matched;
  g_autofree guint8 *tmpl = NULL;
  gsize tmpl_size = 0;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  stats = transfer->indata;
  idx = (stats->timestamps_invalid & REMICRFP_FPSTATS_MATCHING_INV)
        ? -1 : stats->template_matched;

  if (idx < 0)
    {
      remicrfp_complete_verification (ssm, NULL, NULL);
      return;
    }

  if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_IDENTIFY)
    {
      GPtrArray *gallery = NULL;

      fpi_device_get_identify_data (device, &gallery);
      if (gallery)
        prints = g_ptr_array_ref (gallery);
    }
  else
    {
      FpPrint *verify_print = NULL;

      fpi_device_get_verify_data (device, &verify_print);
      prints = g_ptr_array_new_with_free_func (g_object_unref);
      if (verify_print)
        g_ptr_array_add (prints, g_object_ref (verify_print));
    }

  if (!prints || (guint) idx >= prints->len)
    {
      remicrfp_complete_verification (ssm, NULL, NULL);
      return;
    }

  matched = g_ptr_array_index (prints, idx);
  if (!remicrfp_get_print_data (matched, &tmpl, &tmpl_size, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  g_autoptr(FpPrint) scanned = fp_print_new (device);
  fpi_print_set_type (scanned, FPI_PRINT_RAW);
  remicrfp_set_print_data (scanned, tmpl, tmpl_size);
  remicrfp_complete_verification (ssm, matched, g_steal_pointer (&scanned));
}

static void
remicrfp_verify_info_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  struct remicrfp_ec_response_fp_info info;
  RemiCrfpEcTransfer *stats;

  if (!remicrfp_ec_transfer_submit_finish (res, &error) ||
      !remicrfp_fp_info_unpack (self->fp_info_version, transfer->indata,
                                transfer->inlen, &info, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  if (info.template_valid == 0)
    {
      remicrfp_complete_verification (ssm, NULL, NULL);
      return;
    }

  stats = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_STATS, 0,
                                        NULL, 0,
                                        sizeof (struct remicrfp_ec_response_fp_stats));
  remicrfp_ec_transfer_submit_cmd (stats,
                                   fpi_device_get_cancellable (device),
                                   remicrfp_verify_stats_cb, ssm);
}

static void
remicrfp_verify_check_mode_cb (RemiCrfpEcTransfer *transfer, GAsyncResult *res, gpointer user_data)
{
  g_autoptr(GError) error = NULL;
  FpiSsm *ssm = user_data;
  FpDevice *device = fpi_ssm_get_device (ssm);
  guint32 mode;

  if (!remicrfp_ec_transfer_submit_finish (res, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  mode = ((struct remicrfp_ec_response_fp_mode *) transfer->indata)->mode;
  if (mode & REMICRFP_FP_MODE_MATCH)
    {
      fpi_ssm_jump_to_state (ssm, VERIFY_WAIT_EVENT);
      return;
    }

  fpi_device_report_finger_status_changes (device,
                                           FP_FINGER_STATUS_PRESENT,
                                           FP_FINGER_STATUS_NONE);
  if (mode == 0)
    fpi_ssm_next_state (ssm);
  else
    fpi_ssm_mark_failed (ssm,
                         fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO,
                                                   "Unexpected FP mode during match: 0x%x", mode));
}

static void
remicrfp_verify_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  RemiCrfpEcTransfer *transfer;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case VERIFY_CLEAR_STORAGE:
      {
        FpiSsm *sub = fpi_ssm_new (device, remicrfp_clear_storage_run_state, CLEAR_STORAGE_STATES);

        remicrfp_start_subsm (self, sub, NULL, NULL);
        break;
      }

    case VERIFY_FINGER_UP:
      {
        FpiSsm *sub = fpi_ssm_new (device, remicrfp_finger_up_run_state, FINGER_UP_STATES);

        remicrfp_start_subsm (self, sub, NULL, NULL);
        break;
      }

    case VERIFY_ENSURE_KEYS:
      {
        FpiSsm *sub = fpi_ssm_new (device, remicrfp_keys_run_state, KEYS_STATES);

        remicrfp_start_subsm (self, sub, g_new0 (KeysData, 1), g_free);
        break;
      }

    case VERIFY_UPLOAD_TEMPLATES:
      {
        UploadData *udata = g_new0 (UploadData, 1);
        FpiSsm *sub;

        if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_IDENTIFY)
          {
            GPtrArray *gallery = NULL;

            fpi_device_get_identify_data (device, &gallery);
            if (gallery)
              udata->prints = g_ptr_array_ref (gallery);
          }
        else
          {
            FpPrint *print = NULL;

            fpi_device_get_verify_data (device, &print);
            udata->prints = g_ptr_array_new_with_free_func (g_object_unref);
            if (print)
              g_ptr_array_add (udata->prints, g_object_ref (print));
          }

        sub = fpi_ssm_new (device, remicrfp_upload_run_state, UPLOAD_STATES);
        remicrfp_start_subsm (self, sub, udata, upload_data_free);
        break;
      }

    case VERIFY_MATCH_SUBMIT:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = REMICRFP_FP_MODE_MATCH };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }

    case VERIFY_WAIT_EVENT:
      fpi_device_report_finger_status_changes (device,
                                               FP_FINGER_STATUS_NEEDED,
                                               FP_FINGER_STATUS_NONE);
      remicrfp_wait_fp_event (ssm);
      break;

    case VERIFY_CHECK_MODE:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = REMICRFP_FP_MODE_DONT_CHANGE };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer,
                                         fpi_device_get_cancellable (device),
                                         remicrfp_verify_check_mode_cb, ssm);
        break;
      }

    case VERIFY_CHECK_INFO:
      transfer = remicrfp_fp_info_transfer_new (device, self->fp_info_version);
      remicrfp_ec_transfer_submit_cmd (transfer,
                                       fpi_device_get_cancellable (device),
                                       remicrfp_verify_info_cb, ssm);
      break;

    case VERIFY_RESET:
      {
        struct remicrfp_ec_params_fp_mode p = { .mode = 0 };

        transfer = remicrfp_ec_transfer_new_cmd (device, REMICRFP_EC_CMD_FP_MODE, 0,
                                                 &p, sizeof (p),
                                                 sizeof (struct remicrfp_ec_response_fp_mode));
        remicrfp_ec_transfer_submit_cmd (transfer, NULL,
                                         remicrfp_ssm_ec_transfer_cb, ssm);
        break;
      }
    }
}

static void
remicrfp_verify_ssm_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  FpiDeviceAction action = fpi_device_get_current_action (device);

  self->task_ssm = NULL;

  if (error && error->domain == FP_DEVICE_RETRY)
    {
      if (action == FPI_DEVICE_ACTION_VERIFY)
        fpi_device_verify_report (device, FPI_MATCH_ERROR, NULL, g_steal_pointer (&error));
      else
        fpi_device_identify_report (device, NULL, NULL, g_steal_pointer (&error));
    }

  if (action == FPI_DEVICE_ACTION_VERIFY)
    fpi_device_verify_complete (device, error);
  else
    fpi_device_identify_complete (device, error);
}

static void
remicrfp_task_ssm_done (FpiSsm *ssm, FpDevice *device, GError *error)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);

  self->task_ssm = NULL;
  if (error)
    fpi_device_action_error (device, error);
}

/* FpDevice vfuncs */
static void
remicrfp_open (FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  const gchar *path = fpi_device_get_udev_data (device, FPI_DEVICE_UDEV_SUBTYPE_MISC);

  if (!path)
    {
      fpi_device_open_complete (device,
                                fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                          "Missing misc udev device path"));
      return;
    }

  fp_dbg ("Opening %s", path);
  self->fd = open (path, O_RDWR | O_CLOEXEC);
  if (self->fd < 0)
    {
      g_autoptr(GError) error = NULL;

      g_set_error (&error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "Failed to open %s: %s", path, g_strerror (errno));
      fpi_device_open_complete (device, g_steal_pointer (&error));
      return;
    }

  self->fp_info_version = 1;
  remicrfp_init_keys (self);

  g_assert (self->task_ssm == NULL);
  self->task_ssm = fpi_ssm_new (device, remicrfp_open_run_state, OPEN_STATES);
  fpi_ssm_start (self->task_ssm, remicrfp_open_ssm_done);
}

static void
remicrfp_close (FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);

  remicrfp_reset_sync (device);

  if (self->fd >= 0)
    {
      close (self->fd);
      self->fd = -1;
    }

  fpi_device_close_complete (device, NULL);
}

static void
remicrfp_cancel (FpDevice *device)
{
  remicrfp_reset_sync (device);
}

static void
remicrfp_suspend (FpDevice *device)
{
  remicrfp_reset_sync (device);
  fpi_device_suspend_complete (device, NULL);
}

static void
remicrfp_enroll (FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);
  EnrollData *edata = g_new0 (EnrollData, 1);

  g_assert (self->task_ssm == NULL);
  self->task_ssm = fpi_ssm_new (device, remicrfp_enroll_run_state, ENROLL_STATES);
  ssm_attach_data (self->task_ssm, edata, g_free);
  fpi_ssm_start (self->task_ssm, remicrfp_enroll_ssm_done);
}

static void
remicrfp_identify_verify (FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);

  g_assert (self->task_ssm == NULL);
  self->task_ssm = fpi_ssm_new (device, remicrfp_verify_run_state, VERIFY_STATES);
  ssm_attach_data (self->task_ssm, NULL, NULL);
  fpi_ssm_start (self->task_ssm, remicrfp_verify_ssm_done);
}

static void
remicrfp_clear_storage (FpDevice *device)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (device);

  g_assert (self->task_ssm == NULL);
  self->task_ssm = fpi_ssm_new (device, remicrfp_clear_storage_run_state, CLEAR_STORAGE_STATES);
  ssm_attach_data (self->task_ssm, NULL, NULL);
  fpi_ssm_start (self->task_ssm, remicrfp_task_ssm_done);
}

static void
fpi_device_remicrfp_finalize (GObject *object)
{
  FpiDeviceRemiCrfp *self = FPI_DEVICE_REMICRFP (object);

  if (self->fd >= 0)
    {
      close (self->fd);
      self->fd = -1;
    }

  G_OBJECT_CLASS (fpi_device_remicrfp_parent_class)->finalize (object);
}

static void
fpi_device_remicrfp_init (FpiDeviceRemiCrfp *self)
{
  self->fd = -1;
  self->fp_info_version = 1;
}

static void
fpi_device_remicrfp_class_init (FpiDeviceRemiCrfpClass *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  object_class->finalize = fpi_device_remicrfp_finalize;

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = REMICRFP_DRIVER_FULLNAME;
  dev_class->type = FP_DEVICE_TYPE_UDEV;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table = remicrfp_id_table;
  dev_class->nr_enroll_stages = REMICRFP_NR_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->open = remicrfp_open;
  dev_class->close = remicrfp_close;
  dev_class->cancel = remicrfp_cancel;
  dev_class->suspend = remicrfp_suspend;
  dev_class->enroll = remicrfp_enroll;
  dev_class->identify = remicrfp_identify_verify;
  dev_class->verify = remicrfp_identify_verify;
  dev_class->clear_storage = remicrfp_clear_storage;

  fpi_device_class_auto_initialize_features (dev_class);
}
