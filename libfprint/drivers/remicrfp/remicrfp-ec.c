/*
 * remicrfp - Async ChromeOS EC transfer helpers
 *
 * Copyright (C) 2026 Remik1r3n <remik1r3n@outlook.com>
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
#include <sys/ioctl.h>

#include "remicrfp.h"
#include "remicrfp-ec.h"
#include "fpi-log.h"

static FpDeviceError
ec_result_to_fp_error (int ec_result)
{
  if (ec_result == EC_RES_BUSY)
    return FP_DEVICE_ERROR_BUSY;
  if (ec_result == EC_RES_ACCESS_DENIED)
    return FP_DEVICE_ERROR_NOT_SUPPORTED;
  return FP_DEVICE_ERROR_PROTO;
}

static struct remicrfp_cros_ec_command_v2 *
build_raw_cmd (RemiCrfpEcTransfer *transfer)
{
  gsize total = sizeof (struct remicrfp_cros_ec_command_v2) +
                MAX (transfer->outsize, transfer->insize);
  struct remicrfp_cros_ec_command_v2 *cmd = g_malloc0 (total);

  cmd->command = transfer->command;
  cmd->version = transfer->version;
  cmd->result = 0xff;
  cmd->outsize = transfer->outsize;
  cmd->insize = transfer->insize;

  if (transfer->outsize > 0 && transfer->outdata)
    memcpy (cmd->data, transfer->outdata, transfer->outsize);

  return cmd;
}

static int
do_ioctl_xcmd (RemiCrfpEcTransfer                 *transfer,
               struct remicrfp_cros_ec_command_v2 *cmd,
               GError                            **error)
{
  int fd = remicrfp_get_fd (FPI_DEVICE_REMICRFP (transfer->device));
  int r;

  if (fd < 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL,
                           "Device file descriptor is not open");
      return -1;
    }

  r = ioctl (fd, REMICRFP_CROS_EC_DEV_IOCXCMD_V2, cmd);
  if (r < 0)
    {
      g_set_error (error,
                   G_IO_ERROR,
                   g_io_error_from_errno (errno),
                   "ioctl failed: %s",
                   g_strerror (errno));
      return -1;
    }

  transfer->ec_result = cmd->result;

  if (cmd->result != EC_RES_SUCCESS)
    {
      g_set_error (error,
                   FP_DEVICE_ERROR,
                   ec_result_to_fp_error (cmd->result),
                   "command failed: %s",
                   remicrfp_strresult (cmd->result));
      return -1;
    }

  transfer->inlen = MIN (r, transfer->insize);
  if (transfer->inlen > 0 && transfer->indata)
    memcpy (transfer->indata, cmd->data, transfer->inlen);

  return r;
}

static void
command_thread_func (GTask        *task,
                     gpointer      source_object,
                     gpointer      task_data,
                     GCancellable *cancellable)
{
  RemiCrfpEcTransfer *transfer = task_data;
  g_autofree struct remicrfp_cros_ec_command_v2 *cmd = NULL;
  g_autoptr(GError) error = NULL;
  int r;

  if (g_task_return_error_if_cancelled (task))
    return;

  cmd = build_raw_cmd (transfer);
  r = do_ioctl_xcmd (transfer, cmd, &error);

  if (g_task_return_error_if_cancelled (task))
    return;

  if (r < 0)
    {
      g_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  g_task_return_boolean (task, TRUE);
}

static void
eventmask_thread_func (GTask        *task,
                       gpointer      source_object,
                       gpointer      task_data,
                       GCancellable *cancellable)
{
  RemiCrfpEcTransfer *transfer = task_data;
  g_autoptr(GError) error = NULL;
  int fd;
  int r;

  if (g_task_return_error_if_cancelled (task))
    return;

  fd = remicrfp_get_fd (FPI_DEVICE_REMICRFP (transfer->device));
  if (fd < 0)
    {
      g_task_return_error (task,
                           fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                                     "Device file descriptor is not open"));
      return;
    }

  r = ioctl (fd, REMICRFP_CROS_EC_DEV_IOCEVENTMASK_V2, transfer->event_mask);
  if (r < 0)
    {
      g_set_error (&error,
                   G_IO_ERROR,
                   g_io_error_from_errno (errno),
                   "ioctl failed: %s",
                   g_strerror (errno));
      g_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  g_task_return_boolean (task, TRUE);
}

RemiCrfpEcTransfer *
remicrfp_ec_transfer_new_cmd (FpDevice     *device,
                              int           command,
                              int           version,
                              gconstpointer outdata,
                              int           outsize,
                              int           insize)
{
  RemiCrfpEcTransfer *transfer;

  g_assert (device != NULL);
  g_assert (outsize == 0 || outdata != NULL);

  transfer = g_malloc0 (sizeof (*transfer));
  transfer->device = device;
  transfer->command = command;
  transfer->version = version;
  transfer->ec_result = -1;
  transfer->outsize = outsize;
  transfer->insize = insize;

  if (outsize > 0)
    transfer->outdata = g_memdup2 (outdata, outsize);

  if (insize > 0)
    transfer->indata = g_malloc0 (insize);

  return transfer;
}

RemiCrfpEcTransfer *
remicrfp_ec_transfer_new_eventmask (FpDevice     *device,
                                    unsigned long event_mask)
{
  RemiCrfpEcTransfer *transfer;

  g_assert (device != NULL);

  transfer = g_malloc0 (sizeof (*transfer));
  transfer->device = device;
  transfer->ec_result = -1;
  transfer->event_mask = event_mask;

  return transfer;
}

void
remicrfp_ec_transfer_free (RemiCrfpEcTransfer *transfer)
{
  if (!transfer)
    return;

  g_clear_pointer (&transfer->outdata, g_free);
  g_clear_pointer (&transfer->indata, g_free);
  g_free (transfer);
}

typedef struct
{
  RemiCrfpEcTransferCallback callback;
  gpointer                   user_data;
} CallbackData;

static void
submit_cb_wrapper (GObject *src, GAsyncResult *result, gpointer user_data)
{
  g_autofree CallbackData *cd = user_data;
  RemiCrfpEcTransfer *transfer = g_task_get_task_data (G_TASK (result));

  cd->callback (transfer, result, cd->user_data);
}

static void
submit_to_task (RemiCrfpEcTransfer        *transfer,
                GCancellable              *cancellable,
                RemiCrfpEcTransferCallback callback,
                gpointer                   user_data,
                GTaskThreadFunc            thread_func)
{
  g_autoptr(GTask) task = NULL;
  CallbackData *cd = g_new (CallbackData, 1);

  cd->callback = callback;
  cd->user_data = user_data;

  task = g_task_new (G_OBJECT (transfer->device), cancellable, submit_cb_wrapper, cd);
  g_task_set_task_data (task, transfer, (GDestroyNotify) remicrfp_ec_transfer_free);
  g_task_run_in_thread (task, thread_func);
}

void
remicrfp_ec_transfer_submit_cmd (RemiCrfpEcTransfer        *transfer,
                                 GCancellable              *cancellable,
                                 RemiCrfpEcTransferCallback callback,
                                 gpointer                   user_data)
{
  g_assert (transfer != NULL);
  g_assert (callback != NULL);

  if (G_UNLIKELY (fpi_log_is_debug_transfer_enabled ()))
    g_debug ("EC cmd 0x%04x v%d (out=%d, in=%d)",
             transfer->command, transfer->version, transfer->outsize, transfer->insize);

  submit_to_task (transfer, cancellable, callback, user_data, command_thread_func);
}

void
remicrfp_ec_transfer_submit_eventmask (RemiCrfpEcTransfer        *transfer,
                                       GCancellable              *cancellable,
                                       RemiCrfpEcTransferCallback callback,
                                       gpointer                   user_data)
{
  g_assert (transfer != NULL);
  g_assert (callback != NULL);

  submit_to_task (transfer, cancellable, callback, user_data, eventmask_thread_func);
}

gboolean
remicrfp_ec_transfer_submit_finish (GAsyncResult *result,
                                    GError      **error)
{
  GTask *task = G_TASK (result);
  RemiCrfpEcTransfer *transfer = g_task_get_task_data (task);

  g_assert (g_task_is_valid (result, G_OBJECT (transfer->device)));

  return g_task_propagate_boolean (task, error);
}

gboolean
remicrfp_ec_transfer_submit_sync (RemiCrfpEcTransfer *transfer,
                                  GError            **error)
{
  g_autofree struct remicrfp_cros_ec_command_v2 *cmd = NULL;

  g_assert (transfer != NULL);

  cmd = build_raw_cmd (transfer);
  return do_ioctl_xcmd (transfer, cmd, error) >= 0;
}

void
remicrfp_ssm_ec_transfer_cb (RemiCrfpEcTransfer *transfer,
                             GAsyncResult       *result,
                             gpointer            user_data)
{
  FpiSsm *ssm = user_data;
  g_autoptr(GError) error = NULL;

  if (!remicrfp_ec_transfer_submit_finish (result, &error))
    {
      fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
      return;
    }

  fpi_ssm_next_state (ssm);
}
